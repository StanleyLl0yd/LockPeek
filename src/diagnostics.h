#pragma once
#include "scanner.h"
#include <string_view>
#include <iterator>
#include <optional>
#include <algorithm>
#include <cstdio>

namespace lockpeek {
// Report the same uncertainty for every presentation, including counter-only
// partial observations and cancellation. Target identity is reported separately.
constexpr bool DiagnosticIncomplete(const ScanResult& r) noexcept {
    return !r.provisional.empty() || r.partial || r.truncated || r.timeout || r.canceled ||
           r.win32Error || r.ntstatus || r.inaccessible || r.uninspectable ||
           r.skippedPathQueries || (r.mappingRequested && MappingCoverageIncomplete(r.mapping));
}
constexpr bool DiagnosticHoldersOmitted(const ScanResult& r) noexcept {
    return r.canceled || r.timeout || r.win32Error || r.ntstatus;
}
inline std::wstring BatchHolderSummary(const ScanResult& r, bool complete, bool english) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    if (r.canceled || r.timeout)
        return text(L"Holder observation not published for interrupted scan.\r\n",
                    L"Наблюдение процессов прерванной проверки не опубликовано.\r\n");
    if (r.win32Error || r.ntstatus)
        return text(L"Holder observation unavailable after scan error.\r\n",
                    L"Наблюдение процессов недоступно из-за ошибки проверки.\r\n");
    if (r.hits.empty() && !complete)
        return text(L"No confirmed matching handles; observation incomplete.\r\n",
                    L"Совпадающие дескрипторы не подтверждены; наблюдение неполное.\r\n");
    return text(L"Observed holders: ", L"Наблюдаемые процессы: ") + std::to_wstring(r.hits.size()) + L"\r\n";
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
    if (r.uninspectable) add(L"unverified accessible candidates", L"непроверенные доступные кандидаты");
    if (r.skippedPathQueries) add(L"path lookups skipped", L"запросы пути пропущены");
    if (!r.provisional.empty()) add(L"unconfirmed initial observations", L"неподтверждённые первоначальные наблюдения");
    if (r.mappingRequested && MappingCoverageIncomplete(r.mapping)) add(L"mapped-file observation incomplete", L"неполная проверка отображённых файлов");
    if (r.partial && reasons.empty()) add(L"other incomplete evidence", L"другие неполные данные");
    return reasons;
}
inline std::wstring ProvisionalReport(const ScanResult& r, bool english) {
    if (r.provisional.empty()) return {};
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    std::wstring report = text(L"Unconfirmed initial observations (historical; not action targets): ",
                               L"Неподтверждённые первоначальные наблюдения (исторические; без действий): ");
    report += std::to_wstring(r.provisional.size()) + L"\r\n";
    if (r.provisionalIdentity) {
        report += text(L"Bound to the initial file identity, not the current path.\r\n",
                       L"Связаны с исходным идентификатором файла, а не с текущим путём.\r\n");
        report += text(L"Initial volume: ", L"Исходный том: ") + std::to_wstring(r.provisionalIdentity->volume) +
            L" | File ID: ";
        constexpr wchar_t hex[] = L"0123456789abcdef";
        for (auto byte : r.provisionalIdentity->fileId) {
            report += hex[byte >> 4];
            report += hex[byte & 15u];
        }
        report += L"\r\n";
    }
    for (const auto& hit : r.provisional) {
        report += L"  PID " + std::to_wstring(hit.pid) +
                  text(L" | creation ", L" | время создания ") + std::to_wstring(hit.creation) +
                  (hit.match == Match::FileId ? text(L" | initial File ID", L" | первоначальный File ID") :
                   text(L" | initial heuristic path", L" | первоначальный путь (эвристика)")) + L"\r\n";
    }
    report += text(L"Not confirmed by the final scan; the process or file may have changed.\r\n",
                   L"Не подтверждены окончательной проверкой; процесс или файл могли измениться.\r\n");
    return report;
}
inline std::wstring_view MappingProcessName(const ScanResult& r, size_t index) noexcept {
    if (!r.mappingRequested || index >= r.mapping.count ||
        r.mappingNames.size() != r.mapping.count) return {};
    return r.mappingNames[index];
}
inline uint32_t VisibleMappingCount(const ScanResult& r) noexcept {
    return r.mappingRequested && !r.canceled && !r.timeout ? r.mapping.count : 0u;
}
inline std::wstring MappingReasons(const ScanResult& r, bool english) {
    if (!r.mappingRequested) return {};
    const auto& m = r.mapping;
    std::wstring reasons;
    const auto add = [&](const wchar_t* en, const wchar_t* ru) {
        if (!reasons.empty()) reasons += L"; ";
        reasons += english ? en : ru;
    };
    if (r.canceled || (m.flags & MappingCanceled)) add(L"canceled", L"отменена");
    if (r.timeout || (m.flags & MappingTimedOut)) add(L"time limit reached", L"достигнут лимит времени");
    if (m.flags & MappingLimited) add(L"inspection limit reached", L"достигнут лимит проверки");
    if (m.flags & MappingSnapshotIncomplete) add(L"process list incomplete", L"неполный список процессов");
    if (m.flags & MappingTruncated) add(L"match limit reached", L"достигнут лимит совпадений");
    if (!m.requested || m.visited != m.requested) add(L"process list not fully visited", L"список процессов обработан не полностью");
    if (m.excluded) add(L"excluded processes", L"исключённые процессы");
    if (m.unavailable) add(L"inaccessible processes", L"недоступные процессы");
    if (m.unstable) add(L"changed process identities", L"изменившиеся процессы");
    if (m.incompleteProcesses) add(L"incomplete region walks", L"неполные обходы областей");
    if (m.uncertain) add(L"uncertain mapped names", L"неопределённые имена отображений");
    if (m.error) add(L"Windows error", L"ошибка Windows");
    return reasons;
}
inline std::wstring MappingReport(const ScanResult& r, bool english) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    if (!r.mappingRequested) return text(L"Mapped files: not checked in this scan.\r\n",
                                         L"Отображённые файлы: в этой проверке не проверялись.\r\n");
    const auto& m = r.mapping;
    std::wstring report = text(L"Mapped images/data (exact native path; heuristic; not action targets): ",
                               L"Отображённые EXE/DLL и данные (точный системный путь; эвристика; без действий): ");
    const auto visible = VisibleMappingCount(r);
    report += std::to_wstring(visible) + L"\r\n";
    for (uint32_t i = 0; i < visible; ++i) {
        const auto& hit = m.hits[i];
        report += L"  PID " + std::to_wstring(hit.pid) +
            text(L" | creation ", L" | время создания ") + std::to_wstring(hit.creation) +
            text(L" | image regions ", L" | области EXE/DLL ") + std::to_wstring(hit.imageRegions) +
            text(L" | data regions ", L" | области данных ") + std::to_wstring(hit.dataRegions);
        report += text(L" | image name ", L" | имя EXE ");
        const auto name = MappingProcessName(r, i);
        report += name.empty() ? text(L"[unavailable]", L"[недоступно]") : std::wstring(name);
        report += L"\r\n";
    }
    report += text(L"Mapping coverage: visited/observed list ", L"Охват отображений: обработано/в списке ") +
        std::to_wstring(m.visited) + L"/" + std::to_wstring(m.requested) +
        text(L"; unavailable/unstable/incomplete processes ", L"; недоступные/изменившиеся/неполные процессы ") +
        std::to_wstring(m.unavailable) + L"/" + std::to_wstring(m.unstable) + L"/" +
        std::to_wstring(m.incompleteProcesses) +
        text(L"; uncertain names ", L"; неопределённые имена ") + std::to_wstring(m.uncertain) + L"\r\n";
    if (m.error) report += text(L"Mapping Win32 error: ", L"Ошибка Windows при проверке отображений: ") +
        std::to_wstring(m.error) + L"\r\n";
    report += text(L"Mapping phase elapsed: ", L"Время проверки отображений: ");
    if (r.mappingElapsedMs)
        report += std::to_wstring(*r.mappingElapsedMs) + text(L" ms\r\n", L" мс\r\n");
    else report += text(L"not started\r\n", L"не запускалась\r\n");
    const auto reasons = MappingReasons(r, english);
    if (!reasons.empty()) report += text(L"Mapping observation incomplete: ", L"Проверка отображений неполная: ") +
        reasons + L".\r\n";
    report += text(L"Counts are memory regions, not handles. Aliases, hardlinks and replacements can be missed or misattributed; no file identity or deletion guarantee.\r\n",
                   L"Числа обозначают области памяти, а не дескрипторы. Алиасы, жёсткие ссылки и замены могут быть пропущены или неверно сопоставлены; идентичность файла и удаление не гарантируются.\r\n");
    return report;
}
inline bool RecordedImageAvailable(const Hit& hit) noexcept {
    return hit.pid != 0 && hit.creation != 0 && !hit.image.empty();
}
// Deliberately narrow input for the Shell PIDL API (MAX_PATH including NUL).
// Copy/details remain available for other recorded paths.
inline bool RevealPathEligible(std::wstring_view path) noexcept {
    if (path.size() < 4 || path.size() >= MAX_PATH ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || path[2] != L'\\') return false;
    for (size_t first = 3; first < path.size();) {
        const auto slash = path.find(L'\\', first);
        const auto end = slash == std::wstring_view::npos ? path.size() : slash;
        const auto part = path.substr(first, end - first);
        if (part.empty() || part.back() == L'.' || part.back() == L' ') return false;
        for (const wchar_t c : part)
            if (c < 32 || c == L'/' || c == L':' || c == L'"' || c == L'<' ||
                c == L'>' || c == L'|' || c == L'?' || c == L'*') return false;
        // Reject DOS device aliases even with an extension or spaces before it.
        auto stem = part.substr(0, part.find(L'.'));
        while (!stem.empty() && stem.back() == L' ') stem.remove_suffix(1);
        wchar_t upper[8]{};
        if (stem.size() < std::size(upper)) {
            for (size_t i = 0; i < stem.size(); ++i)
                upper[i] = stem[i] >= L'a' && stem[i] <= L'z' ? static_cast<wchar_t>(stem[i] - L'a' + L'A') : stem[i];
            const std::wstring_view name(upper, stem.size());
            if (name == L"CON" || name == L"PRN" || name == L"AUX" || name == L"NUL" ||
                name == L"CONIN$" || name == L"CONOUT$" || name == L"CLOCK$" ||
                (name.size() == 4 && (name.starts_with(L"COM") || name.starts_with(L"LPT")) &&
                 ((name[3] >= L'0' && name[3] <= L'9') || name[3] == L'¹' ||
                  name[3] == L'²' || name[3] == L'³'))) return false;
        }
        if (slash == std::wstring_view::npos) return true;
        first = slash + 1;
    }
    return false;
}
inline bool DeleteProbeResultCurrent(bool superseded, uint64_t requestedGeneration, uint64_t currentGeneration,
                                     const TargetIdentity& expected, const ScanResult& current) noexcept {
    return !superseded && requestedGeneration == currentGeneration &&
           current.targetIdentityAvailable && expected.volume == current.targetVolume &&
           expected.fileId == current.targetFileId;
}
inline std::wstring DeleteProbeDescription(const DeleteProbeResult& probe, bool english) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    std::wstring detail;
    switch (probe.status) {
    case DeleteProbeStatus::NotRequested:
        return text(L"Not requested", L"Не запрашивалась");
    case DeleteProbeStatus::Opened:
        detail = text(L"DELETE-access open succeeded for the verified file",
                      L"Открытие с DELETE-доступом удалось для проверенного файла"); break;
    case DeleteProbeStatus::SharingViolation:
        detail = text(L"DELETE-access open: sharing violation at the path; no PID or file identity attributed",
                      L"Открытие с DELETE-доступом: конфликт совместного доступа по пути; PID и идентичность файла не установлены"); break;
    case DeleteProbeStatus::AccessDenied:
        detail = text(L"DELETE-access open: access denied at the path",
                      L"Открытие с DELETE-доступом: отказано в доступе по пути"); break;
    case DeleteProbeStatus::Missing:
        detail = text(L"Path missing; no sharing conclusion",
                      L"Путь отсутствует; вывод о совместном доступе невозможен"); break;
    case DeleteProbeStatus::Changed:
        detail = text(L"Target identity changed; no sharing conclusion",
                      L"Идентичность файла изменилась; вывод о совместном доступе невозможен"); break;
    case DeleteProbeStatus::Unsupported:
        detail = text(L"Unsupported path or file type; no sharing conclusion",
                      L"Неподдерживаемый путь или тип файла; вывод о совместном доступе невозможен"); break;
    case DeleteProbeStatus::OpenFailed:
        detail = text(L"DELETE-access open failed at the path; cause uncertain",
                      L"Ошибка открытия с DELETE-доступом по пути; причина не установлена"); break;
    case DeleteProbeStatus::PreflightFailed:
        detail = text(L"Target validation failed; no verified DELETE-access observation",
                      L"Не удалось проверить файл; результат DELETE-доступа не подтверждён"); break;
    case DeleteProbeStatus::TimedOut:
        detail = text(L"Probe timed out; result unknown", L"Время проверки истекло; результат неизвестен"); break;
    case DeleteProbeStatus::Canceled:
        detail = text(L"Probe canceled; result unknown", L"Проверка отменена; результат неизвестен"); break;
    default:
        detail = text(L"Probe unavailable; result unknown", L"Проверка недоступна; результат неизвестен"); break;
    }
    if (probe.error) detail += text(L" (Win32: ", L" (Win32: ") + std::to_wstring(probe.error) + L")";
    detail += text(L". Point-in-time, current token only. No deletion or rename guarantee.",
                   L". Только на момент проверки и с текущим токеном. Удаление или переименование не гарантировано.");
    return detail;
}

inline std::optional<D3Selection> D3SelectionFor(const ScanResult& result, size_t index,
                                                  uint64_t generation, DWORD self) noexcept {
    if (!generation || index >= result.hits.size() || !result.provisional.empty() || !result.targetIdentityAvailable ||
        result.win32Error || result.ntstatus || result.timeout || result.canceled ||
        !std::any_of(result.targetFileId.begin(), result.targetFileId.end(), [](uint8_t b) { return b != 0; }))
        return {};
    const auto& hit = result.hits[index];
    if (!hit.pid || hit.pid == self || !hit.creation || hit.match != Match::FileId ||
        !hit.service.empty() || !RecordedImageAvailable(hit)) return {};
    if (std::count_if(result.hits.begin(), result.hits.end(),
            [&](const Hit& other) { return other.pid == hit.pid; }) != 1) return {};
    return D3Selection{{hit.pid, hit.creation}, {result.targetVolume, result.targetFileId}, generation};
}
struct D4ReviewSelection {
    ServiceIdentity process{};
    TargetIdentity file{};
    uint64_t generation = 0;
    bool operator==(const D4ReviewSelection&) const = default;
};
// Global coverage is not selected-object authority. Preserve report uncertainty;
// this input permits only a fresh read-only review of a verified row.
inline std::optional<D4ReviewSelection> D4ReviewSelectionFor(const ScanResult& result, size_t index,
        uint64_t generation, DWORD self, bool ordinaryContext) noexcept {
    if (!ordinaryContext || result.truncated ||
        result.debugPrivilegeStatus != DebugPrivilegeStatus::NotElevated || result.debugPrivilegeError)
        return {};
    const auto selected = D3SelectionFor(result, index, generation, self);
    if (!selected) return {};
    return D4ReviewSelection{selected->process, selected->file, selected->generation};
}
inline bool D4DiagnosticElevationCurrent(const D3Selection& reviewed,
        const std::optional<D4ReviewSelection>& current) noexcept {
    return current && reviewed.generation != 0 &&
        *current == D4ReviewSelection{reviewed.process, reviewed.file, reviewed.generation};
}
// Global gaps remain uncertain in the report; this predicate does not classify
// them as unrelated. Only an independently verified row may proceed to a fresh
// selected-process preflight. Failed, interrupted, truncated, provisional or
// ambiguous selection evidence refuses. Availability is not authority.
inline std::optional<D4Selection> D4ActionSelectionFor(const ScanResult& result, size_t index,
        uint64_t generation, DWORD self, bool verifiedContext, bool optedIn, bool elevated = false) noexcept {
    if (!optedIn || !verifiedContext || result.truncated || result.timeout ||
        result.canceled || result.win32Error || result.ntstatus || !result.provisional.empty() ||
        result.debugPrivilegeStatus != (elevated ? DebugPrivilegeStatus::DisabledForAction : DebugPrivilegeStatus::NotElevated) || result.debugPrivilegeError)
        return {};
    const auto selected = D3SelectionFor(result, index, generation, self);
    if (!selected) return {};
    return D4Selection{selected->process, selected->file, selected->generation, 0};
}
inline bool D3ConfirmationCurrent(const D3Selection& confirmed, const D3Selection& current,
                                  ULONGLONG started, ULONGLONG now, bool optedIn) noexcept {
    return optedIn && confirmed.generation != 0 && confirmed == current &&
        now >= started && now - started <= 30000;
}
inline bool D4ConfirmationCurrent(const D4Selection& observed,
        const std::optional<D4Selection>& current, ULONGLONG started, ULONGLONG now,
        bool optedIn) noexcept {
    return optedIn && observed.generation != 0 && observed.slot != 0 && observed.process.pid &&
        observed.process.creation && current && current->process == observed.process &&
        current->file == observed.file && current->generation == observed.generation &&
        current->slot == 0 && now >= started && now - started <= 30000;
}
constexpr bool D4DiagnosticElevationOffer(const D3ReviewResult& review) noexcept {
    return review.status == D3ReviewStatus::Unavailable && review.error == ERROR_ACCESS_DENIED &&
        review.scope == ScopedHolderObservation{} && !review.observedAt;
}
// Fresh UAC on an otherwise eligible selected object: no slot, confirmation,
// operation or privileged authority is carried to the new instance.
constexpr bool D4ActionElevationOffer(const D4ReviewResult& review) noexcept {
    return review.status == D4ReviewStatus::ActionAccessDenied && review.error == ERROR_ACCESS_DENIED &&
        review.scope == ScopedHolderObservation{} && !review.observedAt && !review.slot;
}
inline bool D4ActionElevationCurrent(const D4Selection& reviewed,
        const std::optional<D4Selection>& current) noexcept {
    return current && reviewed.generation != 0 && reviewed.slot == 0 &&
        current->process == reviewed.process && current->file == reviewed.file &&
        current->generation == reviewed.generation && current->slot == 0;
}
inline std::wstring ScopedReviewSummary(const ScopedHolderObservation& scope, bool english) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    std::wstring detail;
    detail += text(L"\r\n\r\nSelected process snapshot: examined candidate records: ",
                   L"\r\n\r\nСнимок выбранного процесса: обработано записей-кандидатов: ");
    detail += std::to_wstring(scope.candidates);
    detail += text(L"; matching File ID: ", L"; совпадения File ID: ") + std::to_wstring(scope.matches);
    detail += text(L"; uncertain: ", L"; непроверенные: ") + std::to_wstring(scope.uncertain);
    if (scope.limited())
        detail += text(L"; inspection limit reached", L"; достигнут лимит проверки");
    if (scope.uncertain) {
        detail += text(L". Uncertainty breakdown: ", L". Причины неопределённости: ");
        bool firstReason = true;
        const auto reason = [&](uint32_t count, const wchar_t* en, const wchar_t* ru) {
            if (!count) return;
            if (!firstReason) detail += L"; ";
            firstReason = false;
            detail += text(en, ru) + std::to_wstring(count);
        };
        reason(scope.invalidRecords, L"invalid records ", L"некорректные записи ");
        reason(scope.duplicateFailures, L"duplication failures ", L"ошибки дублирования ");
        reason(scope.unknownTypes, L"unknown types ", L"неизвестные типы ");
        if (scope.unknownTypes)
            detail += text(L" (first GetFileType Win32: ", L" (первый GetFileType Win32: ") +
                std::to_wstring(scope.firstTypeError) + L")";
        reason(scope.attributeFailures, L"attribute failures ", L"ошибки атрибутов ");
        if (scope.attributeFailures) {
            detail += text(L" (first Win32 error: ", L" (первая ошибка Win32: ") +
                std::to_wstring(scope.firstAttributeError);
            if (scope.mixedAttributeErrors)
                detail += text(L"; multiple error codes", L"; разные коды ошибок");
            detail += L")";
            if (scope.attributeDeniedSnapshotNoRead || scope.attributeDeniedSnapshotRead) {
                detail += text(L"; access-denied records without/with read-attributes right in snapshot ",
                               L"; отказы в доступе без/с правом чтения атрибутов в снимке ");
                detail += std::to_wstring(scope.attributeDeniedSnapshotNoRead) + L"/" +
                    std::to_wstring(scope.attributeDeniedSnapshotRead);
                detail += text(L" (snapshot only)", L" (только снимок)");
            }
        }
        reason(scope.unsupportedObjects, L"unsupported objects ", L"неподдерживаемые объекты ");
        reason(scope.identityFailures, L"identity failures ", L"ошибки идентификации ");
        if (scope.identityFailures)
            detail += text(L" (first File ID error: ", L" (первая ошибка File ID: ") +
                std::to_wstring(scope.firstIdentityError) + L")";
    }
    return detail;
}
inline std::wstring D3ReviewDescription(const D3ReviewResult& review, bool english, bool handleReview = false) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    std::wstring detail;
    switch (review.status) {
    case D3ReviewStatus::HolderObserved:
        detail = text(L"A matching file handle was observed in the selected process during this read-only review.",
                      L"При проверке без изменений в выбранном процессе наблюдался совпадающий файловый дескриптор."); break;
    case D3ReviewStatus::ForceReady:
        detail = text(L"Technical preflight passed at the time of observation; user role recognition is still required.",
                      L"Техническая проверка пройдена на момент наблюдения; требуется распознавание приложения пользователем."); break;
    case D3ReviewStatus::RoleUnavailable:
        detail = text(L"Required application exclusion evidence is unavailable.", L"Необходимые сведения об исключениях недоступны."); break;
    case D3ReviewStatus::ActionDenied:
        detail = text(L"Required process termination access is unavailable.", L"Необходимое право завершения процесса недоступно."); break;
    case D3ReviewStatus::HolderNotObserved:
        detail = text(L"No matching file handle was observed. The file may still be held.",
                      L"Совпадающий дескриптор не наблюдался. Файл может всё ещё удерживаться."); break;
    case D3ReviewStatus::FileChanged:
        detail = text(L"The selected file has changed.", L"Выбранный файл изменился."); break;
    case D3ReviewStatus::ProcessChanged:
        detail = text(L"The recorded process has exited or changed.", L"Зафиксированный процесс завершился или изменился."); break;
    case D3ReviewStatus::Excluded:
        detail = text(L"The process failed a mandatory exclusion check.", L"Процесс не прошёл обязательную проверку исключений."); break;
    case D3ReviewStatus::ContextUnsupported:
        detail = text(L"The current user, session or token context could not be admitted.",
                      L"Текущий пользователь, сеанс или контекст токена не допущен."); break;
    case D3ReviewStatus::Canceled:
        detail = text(L"Review canceled.", L"Проверка отменена."); break;
    case D3ReviewStatus::TimedOut:
        detail = text(L"Review timed out.", L"Время проверки истекло."); break;
    default:
        detail = text(L"Required identity evidence is unavailable.", L"Необходимые сведения об идентичности недоступны."); break;
    }
    if (review.error) detail += text(L" (Win32: ", L" (Win32: ") + std::to_wstring(review.error) + L")";
    if (review.scope.available()) {
        detail += ScopedReviewSummary(review.scope, english);
        if (handleReview) {
            detail += text(L". Same kernel object on repeat slot observation: ",
                           L". Тот же объект ядра при повторной проверке дескриптора: ");
            detail += std::to_wstring(review.scope.sameObjectMatches);
            detail += text(L"; not confirmed on repeat: ", L"; повторно не подтверждено: ");
            detail += std::to_wstring(review.scope.objectRecheckFailed);
            detail += text(L". References are released after review; slot identity can change",
                           L". После проверки ссылки освобождаются; идентичность дескриптора может измениться");
        }
        detail += text(L". The snapshot can change; these are observations, not proof of complete coverage or safe handle closure.",
                       L". Снимок может измениться; наблюдения не доказывают полноту проверки или безопасность закрытия.");
    }
    if (handleReview) {
        detail += text(L"\r\n\r\nRead-only handle review. No handle or process was closed. "
                       L"A matching File ID is not proof of exact handle identity or permission to close it. "
                       L"Closing a foreign handle is a separate expert action with slot-reuse risk and is never performed by this review.",
                       L"\r\n\r\nПроверка дескрипторов без изменений. Ни один дескриптор или процесс не закрыт. "
                       L"Совпадение File ID не доказывает идентичность конкретного дескриптора и не разрешает его закрытие. "
                       L"Закрытие чужого дескриптора — отдельное экспертное действие с риском повторного использования слота; эта проверка его не выполняет.");
        if (review.scope.attributeDeniedSnapshotNoRead)
            detail += text(L" Elevation does not itself change the access granted to an existing handle.",
                           L" Повышение полномочий само по себе не изменяет права уже открытого дескриптора.");
    }
    if (review.status == D3ReviewStatus::Excluded || review.status == D3ReviewStatus::ContextUnsupported ||
        review.status == D3ReviewStatus::RoleUnavailable || review.status == D3ReviewStatus::ActionDenied)
        detail += text(L"\r\n\r\nLeave this process running.", L"\r\n\r\nОставьте этот процесс запущенным.");
    else if (review.status == D3ReviewStatus::HolderObserved)
        detail += text(L"\r\n\r\nIf you recognize an ordinary application you are using, save your work and close it normally first. "
                       L"If unsure, leave it running.",
                       L"\r\n\r\nЕсли вы узнали обычное приложение, с которым работаете, сохраните данные и штатно закройте его. "
                       L"Если не уверены, оставьте его запущенным.");
    else
        detail += text(L"\r\n\r\nScan the file again before considering any action.", L"\r\n\r\nПовторите проверку файла перед любыми действиями.");
    if (handleReview) return detail;
    detail += text(L"\r\nForced termination can lose data, corrupt files or destabilize an application. "
                   L"Application-role eligibility, complete coverage and continuing file ownership are not established. "
                   L"No process was closed by this request. This observation is not permission to terminate a process.",
                   L"\r\nПринудительное завершение может привести к потере данных, повреждению файлов или сбою приложения. "
                   L"Допустимость роли приложения, полнота проверки и дальнейшее удержание файла не установлены. "
                   L"Этот запрос не завершил ни один процесс. Наблюдение не является разрешением на завершение.");
    return detail;
}

inline std::wstring D3ExecutionDescription(const D3ReviewResult& result, bool english) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    std::wstring message;
    switch (result.status) {
    case D3ReviewStatus::Terminated:
        message = text(L"The selected process was observed to exit.", L"Завершение выбранного процесса подтверждено."); break;
    case D3ReviewStatus::TerminationFailed:
        message = text(L"The termination request failed. It was not retried.",
                       L"Запрос завершения не выполнен. Повторный запрос не отправлялся."); break;
    case D3ReviewStatus::TerminationUnconfirmed:
        message = text(L"The termination request was sent, but process exit was not confirmed.",
                       L"Запрос завершения отправлен, но выход процесса не подтверждён."); break;
    default:
        message = D3ReviewDescription(result, english);
        message += text(L"\r\nThe file will be scanned again.", L"\r\nФайл будет проверен повторно.");
        return message;
    }
    if (result.error) message += L" (Win32: " + std::to_wstring(result.error) + L")";
    message += text(L"\r\nThe file will be scanned again. Other holders may remain; deletion is not guaranteed.",
                    L"\r\nФайл будет проверен повторно. Другие процессы могут удерживать его; удаление не гарантировано.");
    return message;
}
inline std::wstring D4HandleLabel(uintptr_t slot) {
    wchar_t buffer[32]{};
    swprintf_s(buffer, L"0x%llX", static_cast<unsigned long long>(slot));
    return buffer;
}
inline std::wstring D4ReviewDescription(const D4ReviewResult& review, bool english) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    std::wstring detail;
    switch (review.status) {
    case D4ReviewStatus::Eligible:
        detail = text(L"One matching regular-file handle was positively observed in the selected process.",
                      L"В выбранном процессе положительно наблюдался один совпадающий дескриптор обычного файла.");
        detail += text(L" Observed handle: ", L" Наблюдаемый дескриптор: ") + D4HandleLabel(review.slot);
        break;
    case D4ReviewStatus::NoHandle:
        detail = text(L"No matching regular-file handle was positively observed. Handle closure is refused.",
                      L"Совпадающий дескриптор обычного файла не подтверждён. Закрытие дескриптора отклонено."); break;
    case D4ReviewStatus::AmbiguousHandles:
        detail = text(L"More than one matching handle was observed. The selection is ambiguous; handle closure is refused.",
                      L"Наблюдалось несколько совпадающих дескрипторов. Выбор неоднозначен; закрытие дескриптора отклонено."); break;
    case D4ReviewStatus::Uncertain:
        detail = text(L"Required selected-handle evidence is partial or uncertain. Handle closure is refused.",
                      L"Необходимые сведения о выбранном дескрипторе неполны или неопределённы. Закрытие дескриптора отклонено."); break;
    case D4ReviewStatus::FileChanged:
        detail = text(L"The selected file has changed.", L"Выбранный файл изменился."); break;
    case D4ReviewStatus::ProcessChanged:
        detail = text(L"The recorded process has exited or changed.", L"Зафиксированный процесс завершился или изменился."); break;
    case D4ReviewStatus::Excluded:
        detail = text(L"The process failed a mandatory exclusion check.", L"Процесс не прошёл обязательную проверку исключений."); break;
    case D4ReviewStatus::ContextUnsupported:
        detail = text(L"The current user, session or token context could not be admitted.",
                      L"Текущий пользователь, сеанс или контекст токена не допущен."); break;
    case D4ReviewStatus::RoleUnavailable:
        detail = text(L"Required application exclusion evidence is unavailable or ambiguous.",
                      L"Необходимые сведения об исключениях роли недоступны или неоднозначны."); break;
    case D4ReviewStatus::AccessDenied:
        detail = text(L"Access was denied before required process role and selected-handle checks were complete. No handle was closed.",
                      L"При проверке выбранного дескриптора отказано в доступе. Ни один дескриптор не закрыт."); break;
    case D4ReviewStatus::ActionAccessDenied:
        detail = text(L"The review reached the selected ordinary process, but access needed to verify the handle or retain a local reference was denied. No handle was closed; a fresh elevated Expert Mode review may be offered.",
                      L"Проверка дошла до выбранного обычного процесса, но отказано в доступе для проверки дескриптора или удержания локальной ссылки. Дескриптор не закрыт; может быть предложена новая проверка экспертного режима с повышением."); break;
    case D4ReviewStatus::Canceled:
        detail = text(L"Review canceled.", L"Проверка отменена."); break;
    case D4ReviewStatus::TimedOut:
        detail = text(L"Review timed out.", L"Время проверки истекло."); break;
    default:
        detail = text(L"Required selected-handle identity evidence is unavailable.",
                      L"Необходимые сведения об идентичности выбранного дескриптора недоступны."); break;
    }
    if (review.error) detail += text(L" (Win32: ", L" (Win32: ") + std::to_wstring(review.error) + L")";
    switch (review.stage) {
    case D4ReviewStage::None: break;
    case D4ReviewStage::InitialReview:
        detail += text(L"\r\nD4.1 Initial selection review", L"\r\nD4.1 Первичная проверка выбора"); break;
    case D4ReviewStage::Process:
        detail += text(L"\r\nD4.2 Process and session check", L"\r\nD4.2 Проверка процесса и сеанса"); break;
    case D4ReviewStage::Duplicate:
        detail += text(L"\r\nD4.3 Duplicate handle for FILE_READ_ATTRIBUTES",
                       L"\r\nD4.3 Дублирование дескриптора с FILE_READ_ATTRIBUTES"); break;
    case D4ReviewStage::RetainedFile:
        detail += text(L"\r\nD4.4 File identity on the local copy", L"\r\nD4.4 Проверка файла по локальной копии дескриптора"); break;
    case D4ReviewStage::Recheck:
        detail += text(L"\r\nD4.5 Recheck with the object retained", L"\r\nD4.5 Повторная проверка с удержанием объекта"); break;
    case D4ReviewStage::Retain:
        detail += text(L"\r\nD4.6 Keep the object for confirmation", L"\r\nD4.6 Удержание объекта для подтверждения"); break;
    }
    if ((review.status == D4ReviewStatus::Uncertain || review.status == D4ReviewStatus::AmbiguousHandles) &&
        review.scope.available()) {
        detail += ScopedReviewSummary(review.scope, english);
        if (review.scope.unknownTypes || review.scope.attributeFailures || review.scope.identityFailures) {
            detail += text(L"\r\nFirst device type (unknown / attributes / ID, 0 unavailable): ",
                           L"\r\nПервый тип устройства (тип / атрибуты / ID, 0 нет данных): ");
            detail += std::to_wstring(review.scope.unknownDevice) + L"/" +
                std::to_wstring(review.scope.attributeDevice) + L"/" + std::to_wstring(review.scope.identityDevice);
        }
        if (review.scope.objectRecheckFailed)
            detail += text(L". Object recheck failed: ", L". Не подтверждено при повторной проверке объекта: ") +
                std::to_wstring(review.scope.objectRecheckFailed);
        if (review.scope.uncertain)
            detail += text(L". Other handles could refer to this file. Save your work and close the file in the application.",
                           L". Другие дескрипторы могут относиться к этому файлу. Сохраните работу и закройте файл в приложении.");
    }
    if (review.status == D4ReviewStatus::Eligible) {
        detail += text(L"\r\nInspected candidate records: ", L"\r\nОбработано записей-кандидатов: ") +
            std::to_wstring(review.scope.candidates);
        detail += text(L"; matching handles: ", L"; совпадающих дескрипторов: ") +
            std::to_wstring(review.scope.matches);
        detail += text(L"; uncertain other candidates: ", L"; неопределённых других кандидатов: ") +
            std::to_wstring(review.scope.uncertain);
        detail += text(L". Other candidate uncertainty is preserved and is not targeted.",
                       L". Неопределённость других кандидатов сохраняется; они не являются целью.");
    }
    detail += text(L"\r\nNo handle or process was closed by this review. "
                   L"A remote handle slot can be reused between validation and action; "
                   L"closure is not atomic and can affect an unrelated object. "
                   L"Finite checks do not prove absence of slot reuse.",
                   L"\r\nЭта проверка не закрыла ни один дескриптор или процесс. "
                   L"Удалённый слот дескриптора может быть повторно использован между проверкой и действием; "
                   L"закрытие не атомарно и может затронуть посторонний объект. "
                   L"Конечные проверки не доказывают отсутствие повторного использования слота.");
    if (review.status != D4ReviewStatus::Eligible)
        detail += text(L"\r\nScan the file again before considering any action.",
                       L"\r\nПовторите проверку файла перед любыми действиями.");
    return detail;
}
inline std::wstring D4CloseDescription(const D4CloseResult& result, bool english) {
    const auto text = [english](const wchar_t* en, const wchar_t* ru) { return english ? en : ru; };
    std::wstring detail;
    switch (result.status) {
    case D4CloseStatus::Refused:
        detail = text(L"Handle closure was refused before any source-close request. No source-close API call was issued.",
                      L"Закрытие дескриптора отклонено до запроса на закрытие источника. Вызов API закрытия источника не выполнялся."); break;
    case D4CloseStatus::Canceled:
        detail = text(L"The confirmation expired or was canceled before the request. No source-close API call was issued.",
                      L"Подтверждение истекло или было отменено до запроса. Вызов API закрытия источника не выполнялся."); break;
    case D4CloseStatus::ActionAccessDeniedBeforeClose:
        detail = text(L"The confirmed operation was blocked by access denial before any source-close request. No handle was closed and no automatic retry will occur.",
                      L"Подтверждённая операция заблокирована отказом в доступе до запроса закрытия источника. Дескриптор не закрыт; автоматического повтора не будет."); break;
    case D4CloseStatus::RequestFailedUncertain:
        detail = text(L"The single source-close API call reported failure. Windows may still have changed the source slot; the observed result is uncertain. The request was not retried.",
                      L"Единственный вызов API закрытия источника сообщил об ошибке. Windows всё равно мог изменить слот источника; наблюдаемый результат неопределён. Повторный запрос не выполнялся."); break;
    case D4CloseStatus::ClosedExpected:
        detail = text(L"The single source-close API call succeeded and returned the retained expected file object. The source slot can still be reused and other handles may remain; this does not prove release or deletion safety.",
                      L"Единственный вызов API закрытия источника успешен и вернул сохранённый ожидаемый файловый объект. Слот источника всё ещё может быть повторно использован, а другие дескрипторы могут остаться; это не доказывает освобождение или безопасность удаления."); break;
    case D4CloseStatus::ClosedObjectMismatch:
        detail = text(L"The single source-close API call succeeded but returned a different kernel object than the retained expected file object. Wrong-object closure may have occurred. No retry was attempted.",
                      L"Единственный вызов API закрытия источника успешен, но вернул другой объект ядра вместо сохранённого ожидаемого файлового объекта. Возможно закрытие постороннего объекта. Повторная попытка не выполнялась."); break;
    default:
        detail = text(L"The single source-close API call reported success, but the returned object could not be verified. The observed result is uncertain. No retry was attempted.",
                      L"Единственный вызов API закрытия источника сообщил об успехе, но вернувшийся объект не удалось проверить. Наблюдаемый результат неопределён. Повторная попытка не выполнялась."); break;
    }
    if (result.error) detail += text(L" (Win32: ", L" (Win32: ") + std::to_wstring(result.error) + L")";
    detail += text(L"\r\nAPI request: ", L"\r\nЗапрос API: ");
    if (!result.sourceCloseCalls) detail += text(L"not issued", L"не выполнялся");
    else if (result.apiSuccess) detail += text(L"succeeded (one call)", L"успешен (один вызов)");
    else detail += text(L"failed (one call, Win32 ", L"ошибка (один вызов, Win32 ") +
        std::to_wstring(result.apiError) + L")";
    detail += text(L"\r\nObserved result: ", L"\r\nНаблюдаемый результат: ");
    if (result.returnedExpectedObject) detail += text(L"retained expected object returned", L"возвращён сохранённый ожидаемый объект");
    else if (result.returnedDifferentObject) detail += text(L"different kernel object returned", L"возвращён другой объект ядра");
    else if (result.sourceCloseCalls) detail += text(L"returned object not verified", L"возвращённый объект не проверен");
    else detail += text(L"no source-close observation", L"наблюдение закрытия источника отсутствует");
    switch (result.slotAfter) {
    case D4SlotAfter::Absent: detail += text(L"; source slot now absent", L"; слот источника теперь отсутствует"); break;
    case D4SlotAfter::ExpectedPresent: detail += text(L"; source slot still refers to the expected object", L"; слот источника всё ещё указывает на ожидаемый объект"); break;
    case D4SlotAfter::DifferentObject: detail += text(L"; source slot now refers to a different object", L"; слот источника теперь указывает на другой объект"); break;
    case D4SlotAfter::Unknown: detail += text(L"; source slot state unknown", L"; состояние слота источника неизвестно"); break;
    default: break;
    }
    detail += text(L"\r\nThe file will be scanned again. Disappearance of a handle does not prove release or correct closure. "
                   L"Remote slot reuse is non-atomic and finite owned tests do not prove absence of reuse or wrong-object closure.",
                   L"\r\nФайл будет проверен повторно. Исчезновение дескриптора не доказывает освобождение или корректное закрытие. "
                   L"Повторное использование удалённого слота неатомарно, и конечные тесты на собственных объектах не доказывают отсутствие повторного использования или закрытия постороннего объекта.");
    return detail;
}
inline std::wstring ProcessDetails(const Hit& hit, bool english, bool advice = true) {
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
    } else if (RecordedImageAvailable(hit) && hit.serviceMetadataUnavailable) {
        detail += text(L"Service names: unavailable (optional metadata)\r\n",
                       L"Имена служб: недоступны (дополнительные сведения)\r\n");
    }
    detail += text(L"\r\nThe process may have exited or changed since inspection. An open handle does not prove a deletion lock.",
                   L"\r\nПосле проверки процесс мог завершиться или измениться. Открытый дескриптор не доказывает блокировку удаления.");
    if (!advice) return detail;
    detail += text(L"\r\n\r\nWhat you can do:\r\n", L"\r\n\r\nЧто можно сделать:\r\n");
    if (RecordedImageAvailable(hit) && !hit.service.empty()) {
        detail += text(L"A service was reported. Do not stop services to release this file.",
                       L"Получены сведения о службе. Не останавливайте службы ради освобождения файла.");
    } else {
        detail += text(L"If you recognize an ordinary application you are using, save your work and close the document or application normally. If unsure, leave it running.",
                       L"Если вы узнали обычное приложение, с которым работаете, сохраните данные и штатно закройте документ или приложение. Если не уверены, оставьте его запущенным.");
    }
    detail += text(L"\r\nDo not stop system or security processes. Missing service information does not establish that an application is safe to close. Scan the file again after closing your document or application.",
                   L"\r\nНе останавливайте системные или защитные процессы. Отсутствие сведений о службах не подтверждает безопасность закрытия приложения. После закрытия документа или приложения повторите проверку файла.");
    return detail;
}
} // namespace lockpeek
