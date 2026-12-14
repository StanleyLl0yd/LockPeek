#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/scanner.h"
#include "../src/scan_progress.h"
#include "../src/mapping_wire.h"
#include "../src/folder_diagnostics.h"
#include "ipc_mutation.h"
#include <algorithm>
#include <cstdio>
#include <memory>

namespace lockpeek { int PrivateIpcMutationTests(); }
namespace {
using namespace lockpeek;

bool ScanMutations() {
    WireResult seed{};
    seed.size = sizeof(seed);
    seed.flags = 4;
    seed.targetFileId[0] = 1;
    seed.eligibleHandles = seed.examinedHandles = seed.count = 1;
    seed.hits[0] = {42, static_cast<uint32_t>(Match::FileId), 123};
    return ValidWire(seed) && qa::Mutations(seed, [](const WireResult& w) {
        if (!ValidWire(w)) return true;
        if (w.magic != kMagic || w.size != sizeof(w) || w.count > kMaxHits ||
            w.inaccessibleDetailsCount > kMaxInaccessibleDetails ||
            w.examinedHandles > w.eligibleHandles ||
            uint64_t{w.count} + w.uninspectable + w.inaccessibleHandleCandidates +
                w.cachedNegativeHandles > w.examinedHandles ||
            (w.count && (w.win32Error || w.ntstatus))) return false;
        const bool known = std::any_of(w.targetFileId.begin(), w.targetFileId.end(),
            [](uint8_t b) { return b != 0; });
        if (known != ((w.flags & 4u) != 0) || (!known && w.targetVolume) ||
            ((w.flags & 10u) && !(w.flags & 1u)) ||
            (w.examinedHandles < w.eligibleHandles && !(w.flags & 8u))) return false;
        for (uint32_t i = 0; i < w.count; ++i)
            if (!w.hits[i].pid || (w.hits[i].match != 1 && w.hits[i].match != 2) ||
                (!w.hits[i].creation && !(w.flags & 1u))) return false;
        return true;
    }, 0x4c504b37u);
}

bool ProgressMutations() {
    WireScanProgress first{};
    first.size = sizeof(first);
    first.hit = {42, static_cast<uint32_t>(Match::FileId), 123};
    auto finalStorage = std::make_unique<WireResult>();
    auto& final = *finalStorage;
    final.size = sizeof(final);
    using Stream = std::array<std::byte, sizeof(first) + sizeof(final) + 1>;
    auto seedStorage = std::make_unique<Stream>();
    auto& seed = *seedStorage;
    std::memcpy(seed.data(), &first, sizeof(first));
    std::memcpy(seed.data() + sizeof(first), &final, sizeof(final));
    qa::Random rng{0x4c505031u};
    for (size_t i = 0; i < 2048; ++i) {
        auto bytesStorage = std::make_unique<Stream>(seed);
        auto& bytes = *bytesStorage;
        qa::Mutate(bytes, rng, i);
        const size_t length = i % 4 == 0 ? rng.index(bytes.size() + 1) :
            (i % 4 == 1 ? bytes.size() : bytes.size() - 1);
        const auto input = std::span<const std::byte>{bytes}.first(length);
        auto wholeStorage = std::make_unique<ScanProgressReader>();
        auto fragmentedStorage = std::make_unique<ScanProgressReader>();
        auto& whole = *wholeStorage;
        auto& fragmented = *fragmentedStorage;
        const bool ok = whole.append(input);
        bool fragmentsOk = true;
        size_t pos = 0;
        while (pos < input.size() && fragmentsOk) {
            const size_t take = (std::min)(input.size() - pos, 1 + rng.index(257));
            fragmentsOk = fragmented.append(input.subspan(pos, take));
            pos += take;
        }
        if (ok != fragmentsOk || whole.invalid() != fragmented.invalid() ||
            whole.incompleteRecord() != fragmented.incompleteRecord() ||
            whole.provisional().size() != fragmented.provisional().size() ||
            bool(whole.terminal()) != bool(fragmented.terminal())) return false;
        if (whole.invalid() && (!whole.provisional().empty() || whole.terminal())) return false;
        if (whole.terminal() && (!ValidWire(*whole.terminal()) || whole.incompleteRecord() ||
            std::memcmp(whole.terminal(), fragmented.terminal(), sizeof(WireResult)))) return false;
        for (size_t j = 0; j < whole.provisional().size(); ++j) {
            const auto& a = whole.provisional()[j];
            const auto& b = fragmented.provisional()[j];
            if (!a.pid || !a.creation || (a.match != 1 && a.match != 2) ||
                a.pid != b.pid || a.creation != b.creation || a.match != b.match) return false;
        }
    }
    return true;
}


bool GroupProgressMutations() {
    WireGroupAdmission admission{};
    admission.size = sizeof(admission);
    admission.count = 3;
    admission.mask = 5;
    admission.identities[0].fileId[0] = 9;
    admission.identities[2] = admission.identities[0];
    WireGroupProgress first{};
    first.size = sizeof(first);
    first.mask = 5;
    first.identity = admission.identities[0];
    first.hit = {42, static_cast<uint32_t>(Match::FileId), 123};
    auto terminal = std::make_unique<WireGroup>();
    terminal->size = sizeof(*terminal);
    terminal->count = 3;
    terminal->snapshots = 2;
    terminal->eligible = terminal->examined = 1;
    terminal->rows[0].flags = 4;
    terminal->rows[0].identity = admission.identities[0];
    terminal->rows[0].count = 1;
    terminal->rows[0].hits[0] = first.hit;
    terminal->rows[2] = terminal->rows[0];
    using Stream = std::array<std::byte, sizeof(admission) + sizeof(first) + sizeof(WireGroup) + 1>;
    auto seed = std::make_unique<Stream>();
    std::memcpy(seed->data(), &admission, sizeof(admission));
    std::memcpy(seed->data() + sizeof(admission), &first, sizeof(first));
    std::memcpy(seed->data() + sizeof(admission) + sizeof(first), terminal.get(), sizeof(*terminal));
    qa::Random rng{0x4c475032u};
    for (size_t i = 0; i < 2048; ++i) {
        auto bytes = std::make_unique<Stream>(*seed);
        qa::Mutate(*bytes, rng, i);
        const size_t length = i % 4 == 0 ? rng.index(bytes->size() + 1) :
            (i % 4 == 1 ? bytes->size() : bytes->size() - 1);
        const auto input = std::span<const std::byte>{*bytes}.first(length);
        auto whole = std::make_unique<GroupProgressReader>(3);
        auto fragmented = std::make_unique<GroupProgressReader>(3);
        const bool ok = whole->append(input);
        bool fragmentsOk = true;
        size_t pos = 0;
        while (pos < input.size() && fragmentsOk) {
            const size_t take = (std::min)(input.size() - pos, 1 + rng.index(257));
            fragmentsOk = fragmented->append(input.subspan(pos, take));
            pos += take;
        }
        if (ok != fragmentsOk || whole->invalid() != fragmented->invalid() ||
            whole->incompleteRecord() != fragmented->incompleteRecord() ||
            bool(whole->terminal()) != bool(fragmented->terminal())) return false;
        if (whole->terminal() && (!ValidGroupWire(*whole->terminal(), 3) ||
            std::memcmp(whole->terminal(), fragmented->terminal(), sizeof(WireGroup)))) return false;
        for (size_t row = 0; row < 3; ++row) {
            const auto* a = whole->identity(row);
            const auto* b = fragmented->identity(row);
            const auto x = whole->provisional(row), y = fragmented->provisional(row);
            if (bool(a) != bool(b) || (a && *a != *b) || x.size() != y.size() ||
                x.size() > kMaxHits || (whole->invalid() && (a || !x.empty())) ||
                (!a && !x.empty())) return false;
            for (size_t j = 0; j < x.size(); ++j)
                if (!x[j].pid || !x[j].creation || x[j].match != 1 ||
                    x[j].pid != y[j].pid || x[j].creation != y[j].creation || x[j].match != y[j].match)
                    return false;
        }
    }
    return true;
}

bool MappingMutations() {
    MappingSweep observed{};
    observed.requested = observed.visited = observed.inspected = 1;
    observed.regions = observed.candidates = observed.nameQueries = 1;
    observed.count = observed.matchedProcesses = 1;
    observed.hits[0] = {123, 42, 0, 1};
    MappingWire seed{};
    if (!EncodeMappingWire(observed, seed)) return false;
    return qa::Mutations(seed, [&](const MappingWire& w) {
        MappingSweep parsed = observed;
        if (!DecodeMappingWire(std::as_bytes(std::span{w}), parsed))
            return !parsed.count && parsed.hits[0] == MappingProcessHit{};
        MappingWire canonical{};
        return parsed.count <= kMappingHitLimit && ValidMappingSweep(parsed) &&
            EncodeMappingWire(parsed, canonical) && canonical == w;
    }, 0x4c504d31u);
}

bool GroupMutations() {
    WireGroup seed{};
    seed.size = sizeof(seed);
    seed.count = seed.snapshots = 2;
    seed.eligible = seed.examined = 1;
    seed.rows[0].flags = seed.rows[1].flags = 4;
    seed.rows[0].identity.fileId[0] = 1;
    seed.rows[1].identity.fileId[0] = 2;
    seed.rows[0].count = 1;
    seed.rows[0].hits[0] = {42, static_cast<uint32_t>(Match::FileId), 123};
    return ValidGroupWire(seed, 2) && qa::Mutations(seed, [](const WireGroup& w) {
        if (!ValidGroupWire(w, 2)) return true;
        if (w.count != 2 || w.rows[2].flags || w.rows[2].count || w.examined > w.eligible) return false;
        for (size_t i = 0; i < 2; ++i) {
            const auto& row = w.rows[i];
            if (row.count > kMaxHits || row.count > w.examined) return false;
            for (uint32_t j = 0; j < row.count; ++j)
                if (!row.hits[j].pid || row.hits[j].match != 1) return false;
        }
        return true;
    }, 0x4c504731u);
}

bool FolderMutations() {
    const std::wstring folder = L"C:\\Data";
    WireFolder seed{};
    seed.size = sizeof(seed);
    seed.volume = 1;
    seed.count = seed.visited = 1;
    seed.entries[0].fileId[0] = 1;
    wcscpy_s(seed.entries[0].name, L"file.txt");
    return ValidFolderWire(seed, folder) && qa::Mutations(seed, [&](const WireFolder& w) {
        if (!ValidFolderWire(w, folder)) return true;
        if (w.count > kFolderMaxFiles || w.visited > kFolderMaxEntries) return false;
        for (uint32_t i = 0; i < w.count; ++i) {
            const auto& name = w.entries[i].name;
            if (std::find(std::begin(name), std::end(name), L'\0') == std::end(name)) return false;
        }
        return true;
    }, 0x4c4b4631u);
}

bool ServiceMutations() {
    const std::array<ServiceIdentity, 2> request{{{42, 123}, {43, 456}}};
    WireServiceResult seed{};
    seed.size = sizeof(seed);
    seed.count = 2;
    seed.used = 1;
    seed.entries[0] = {42, 1, 123};
    seed.entries[1] = {43, kServiceUnavailable, 456};
    seed.text[0] = L'A';
    if (!ValidServiceWire(seed, request) || !qa::Mutations(seed, [&](const WireServiceResult& w) {
        if (!ValidServiceWire(w, request)) return true;
        if (w.count != request.size() || w.used > kServiceTextCapacity) return false;
        uint64_t consumed = 0;
        for (size_t i = 0; i < request.size(); ++i) {
            if (w.entries[i].pid != request[i].pid || w.entries[i].creation != request[i].creation)
                return false;
            if (w.entries[i].length != kServiceUnavailable) consumed += w.entries[i].length;
        }
        return consumed == w.used;
    }, 0x4c505331u)) return false;
    const auto encoded = EncodeServiceRequest(request);
    qa::Random rng{0x53434d31u};
    for (size_t i = 0; i < 2048; ++i) {
        auto value = encoded;
        qa::Mutate(std::as_writable_bytes(std::span{value.data(), value.size()}), rng, i);
        if (i % 3 == 0) value.resize(rng.index(value.size() + 1));
        std::vector<ServiceIdentity> decoded(request.begin(), request.end());
        if (DecodeServiceRequest(value, decoded)) {
            if (decoded.empty() || decoded.size() > kMaxHits || EncodeServiceRequest(decoded) != value)
                return false;
        } else if (!decoded.empty()) return false;
    }
    return true;
}

bool MappingNameMutations() {
    const std::array<ServiceIdentity, 2> request{{{42, 123}, {43, 456}}};
    WireServiceResult seed{};
    seed.magic = kMappingNamesMagic;
    seed.size = sizeof(seed);
    seed.count = 2;
    constexpr std::wstring_view name = L"owned.exe";
    seed.used = static_cast<uint32_t>(name.size());
    seed.entries[0] = {42, seed.used, 123};
    seed.entries[1] = {43, kServiceUnavailable, 456};
    std::memcpy(seed.text, name.data(), name.size() * sizeof(wchar_t));
    if (!ValidMappingNamesWire(seed, request) || ValidServiceWire(seed, request)) return false;
    auto bad = seed;
    bad.text[0] = L'\\';
    if (ValidMappingNamesWire(bad, request)) return false;
    bad = seed; bad.text[0] = static_cast<wchar_t>(0x202e);
    if (ValidMappingNamesWire(bad, request)) return false;
    bad = seed; ++bad.entries[0].creation;
    if (ValidMappingNamesWire(bad, request)) return false;
    bad = seed; bad.magic = kServiceMagic;
    if (ValidMappingNamesWire(bad, request)) return false;
    bad = seed; bad.entries[0].length = bad.used = 0;
    if (ValidMappingNamesWire(bad, request)) return false;
    return qa::Mutations(seed, [&](const WireServiceResult& w) {
        if (!ValidMappingNamesWire(w, request)) return true;
        if (w.magic != kMappingNamesMagic || w.count != request.size() || w.used > kServiceTextCapacity)
            return false;
        uint64_t consumed = 0;
        for (size_t i = 0; i < request.size(); ++i) {
            if (w.entries[i].pid != request[i].pid || w.entries[i].creation != request[i].creation)
                return false;
            const auto length = w.entries[i].length;
            if (length != kServiceUnavailable) {
                if (!length || length > 255 || consumed + length > w.used) return false;
                const std::wstring_view namePart(w.text + consumed, length);
                if (namePart.find_first_of(L"\\/:|") != std::wstring_view::npos) return false;
                consumed += length;
            }
        }
        return consumed == w.used;
    }, 0x4c504e31u);
}

bool DeleteMutations() {
    const TargetIdentity expected{1, {1}};
    WireDeleteProbe seed{};
    seed.size = sizeof(seed);
    seed.status = static_cast<uint32_t>(DeleteProbeStatus::Opened);
    seed.verified = expected;
    return ValidDeleteProbeWire(seed, expected) && qa::Mutations(seed, [&](const WireDeleteProbe& w) {
        if (!ValidDeleteProbeWire(w, expected)) return true;
        if (w.status == static_cast<uint32_t>(DeleteProbeStatus::Opened))
            return !w.error && w.verified == expected;
        return w.error && w.verified == TargetIdentity{};
    }, 0x4c445031u);
}

bool HandleBufferMutations() {
    // x64 header (two pointer-sized integers), followed by two 40-byte records.
    std::array<std::byte, 96> seed{};
    const uint64_t expected = 2;
    std::memcpy(seed.data(), &expected, sizeof(expected));
    qa::Random rng{0x4e544831u};
    for (size_t i = 0; i < 2048; ++i) {
        auto bytes = seed;
        qa::Mutate(bytes, rng, i);
        const size_t length = rng.index(bytes.size() + 2);
        size_t count = 999;
        const bool valid = ValidateExtendedHandleBuffer(bytes.data(), bytes.size(), length, count);
        if (valid) {
            if (length < 16 || length > bytes.size() || count > (length - 16) / 40) return false;
        } else if (count) return false;
    }
    return true;
}
}

int IpcMutationTests() {
    int failures = 0;
    const auto run = [&](bool ok, const char* name) {
        std::printf("%s: deterministic IPC mutations %s\n", ok ? "PASS" : "FAIL", name);
        if (!ok) ++failures;
    };
    run(ScanMutations(), "scan");
    run(ProgressMutations(), "progress framing");
    run(MappingMutations(), "mapping");
    run(GroupMutations(), "group");
    run(GroupProgressMutations(), "group progress framing");
    run(FolderMutations(), "folder");
    run(ServiceMutations(), "SCM reply/request");
    run(MappingNameMutations(), "mapping process basename reply");
    run(DeleteMutations(), "DELETE probe");
    run(HandleBufferMutations(), "native handle buffer bounds");
    failures += lockpeek::PrivateIpcMutationTests();
    std::printf("IPC MUTATION FAILURES: %d\n", failures);
    return failures;
}
