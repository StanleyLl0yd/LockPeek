#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/scan_progress.h"
#include <cstdio>

int ScanProgressContractTests() {
    using namespace lockpeek;
    int failures = 0;
    const auto check = [&](bool ok, const char* name) {
        std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
        if (!ok) ++failures;
    };
    WireScanProgress first{};
    first.size = sizeof(first);
    first.hit = {42, static_cast<uint32_t>(Match::FileId), 123};
    const auto bytes = std::as_bytes(std::span{&first, size_t{1}});
    WireResult final{};
    final.size = sizeof(final);
    const auto end = std::as_bytes(std::span{&final, size_t{1}});
    check(ValidWire(final), "progress terminal fixture matches existing wire validation");
    ScanProgressReader fragmented;
    bool accepted = true;
    for (const auto& byte : bytes) accepted = fragmented.append({&byte, 1}) && accepted;
    check(accepted && fragmented.provisional().size() == 1 && !fragmented.terminal() &&
          !fragmented.incompleteRecord(), "progress accepts byte-fragmented complete observation");
    check(fragmented.append(end.first(end.size() - 1)) && fragmented.incompleteRecord() &&
          !fragmented.terminal() && fragmented.provisional().size() == 1,
          "partial terminal retains only earlier complete provisional observation");
    check(fragmented.append(end.last(1)) && fragmented.terminal() && !fragmented.incompleteRecord(),
          "progress terminal becomes available only after exact complete record");
    check(!fragmented.append(bytes) && fragmented.invalid() &&
          fragmented.provisional().empty() && !fragmented.terminal(),
          "progress rejects trailing records and hides corrupted stream evidence");
    ScanProgressReader duplicate;
    check(duplicate.append(bytes) && !duplicate.append(bytes) && duplicate.provisional().empty(),
          "progress rejects duplicate process records");
    ScanProgressReader invalid;
    auto wrong = first;
    wrong.hit.creation = 0;
    check(!invalid.append(std::as_bytes(std::span{&wrong, size_t{1}})),
          "progress rejects unverified provisional process identity");
    ScanProgressReader badLength;
    wrong = first; wrong.size = 0xffffffffu;
    check(!badLength.append(std::as_bytes(std::span{&wrong, size_t{1}})),
          "progress rejects malformed size before payload");
    ScanProgressReader capped;
    bool all = true;
    for (uint32_t i = 1; i <= kMaxHits; ++i) {
        first.hit.pid = i;
        all = capped.append(std::as_bytes(std::span{&first, size_t{1}})) && all;
    }
    check(all && capped.provisional().size() == kMaxHits, "progress accepts bounded maximum observations");
    first.hit.pid = kMaxHits + 1;
    check(!capped.append(std::as_bytes(std::span{&first, size_t{1}})),
          "progress rejects records above capacity");
    ScanProgressReader prefix;
    first.hit.pid = 42;
    check(prefix.append(bytes) && prefix.provisional().size() == 1, "progress accepts initial frame prefix");
    first.hit.pid = 43;
    check(prefix.append(bytes.first(bytes.size() - 1)) && prefix.incompleteRecord() &&
          prefix.provisional().size() == 1 && !prefix.terminal(),
          "partial following frame is never exposed as a second observation");
    ScanProgressReader old;
    check(old.append(end) && old.terminal() && old.provisional().empty(),
          "progress supports final-only worker response");
    return failures;
}
