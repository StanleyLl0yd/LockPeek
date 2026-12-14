#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/scan_progress.h"
#include <cstdio>
#include <memory>


static int GroupProgressContractTests() {
    using namespace lockpeek;
    int failures = 0;
    const auto check = [&](bool ok, const char* name) {
        std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
        if (!ok) ++failures;
    };
    WireGroupAdmission admission{};
    admission.size = sizeof(admission);
    admission.count = 3;
    admission.mask = 5;
    admission.identities[0].fileId[0] = 9;
    admission.identities[2] = admission.identities[0];
    WireGroupProgress frame{};
    frame.size = sizeof(frame);
    frame.mask = 5;
    frame.identity = admission.identities[0];
    frame.hit = {42, static_cast<uint32_t>(Match::FileId), 123};
    const auto bytes = [](const auto& item) { return std::as_bytes(std::span{&item, size_t{1}}); };
    auto terminal = std::make_unique<WireGroup>();
    terminal->size = sizeof(*terminal);
    terminal->count = 3;
    terminal->snapshots = 2;
    terminal->eligible = terminal->examined = 1;
    terminal->rows[0].flags = 4;
    terminal->rows[0].identity = admission.identities[0];
    terminal->rows[0].count = 1;
    terminal->rows[0].hits[0] = frame.hit;
    terminal->rows[2] = terminal->rows[0];
    auto reader = std::make_unique<GroupProgressReader>(3);
    check(reader->append(bytes(admission)) && reader->append(bytes(frame).first(7)) &&
          reader->incompleteRecord() && reader->provisional(0).empty(),
          "group incomplete observation not exposed");
    check(reader->append(bytes(frame).subspan(7)) && reader->provisional(0).size() == 1 &&
          reader->provisional(2).size() == 1 && reader->provisional(1).empty() &&
          reader->identity(0) && *reader->identity(0) == admission.identities[0] &&
          !reader->identity(1), "group progress binds exact alias rows and excludes fallback");
    const auto end = bytes(*terminal);
    check(reader->append(end.first(end.size() - 1)) && !reader->terminal() &&
          reader->provisional(2).size() == 1, "group interrupted terminal keeps only complete historical frames");
    check(reader->append(end.last(1)) && reader->terminal(), "group terminal accepted after exact framing");
    check(!reader->append(bytes(frame)) && reader->invalid() && !reader->terminal() &&
          reader->provisional(0).empty() && !reader->identity(2), "group trailing frame invalidates all evidence");

    reader = std::make_unique<GroupProgressReader>(3);
    auto wrong = frame;
    wrong.mask = 1;
    check(reader->append(bytes(admission)) && !reader->append(bytes(wrong)),
          "group rejects partial alias membership");
    reader = std::make_unique<GroupProgressReader>(3);
    wrong.mask = 7;
    check(reader->append(bytes(admission)) && !reader->append(bytes(wrong)),
          "group rejects cross-row attribution");
    reader = std::make_unique<GroupProgressReader>(3);
    auto distinct = admission;
    distinct.mask = 7;
    distinct.identities[1].fileId[0] = 8;
    wrong = frame; wrong.mask = 2;
    check(reader->append(bytes(distinct)) && !reader->append(bytes(wrong)),
          "group rejects a valid unrelated row mask with mismatched observed File ID");
    reader = std::make_unique<GroupProgressReader>(3);
    wrong = frame; wrong.identity = distinct.identities[1];
    check(reader->append(bytes(distinct)) && !reader->append(bytes(wrong)),
          "group rejects a mismatched observed File ID even with complete alias mask");
    reader = std::make_unique<GroupProgressReader>(3);
    wrong.mask = 2;
    check(reader->append(bytes(distinct)) && reader->append(bytes(wrong)) &&
          reader->provisional(1).size() == 1 && reader->provisional(0).empty() &&
          reader->provisional(2).empty(), "group admits independent observation for its exact identity");
    reader = std::make_unique<GroupProgressReader>(3);
    wrong = frame; wrong.hit.creation = 0;
    check(reader->append(bytes(admission)) && !reader->append(bytes(wrong)),
          "group rejects unverified historical process identity");
    reader = std::make_unique<GroupProgressReader>(3);
    check(reader->append(bytes(admission)) && reader->append(bytes(frame)) &&
          !reader->append(bytes(frame)) && reader->provisional(0).empty(),
          "group duplicate PID invalidates stream");
    reader = std::make_unique<GroupProgressReader>(3);
    check(reader->append(bytes(admission)) && reader->append(bytes(frame)), "group consistent initial frame");
    terminal->rows[2].identity.fileId[0] = 8;
    check(ValidGroupWire(*terminal, 3) && !reader->append(bytes(*terminal)) &&
          !reader->identity(0) && reader->provisional(2).empty(),
          "independently valid group terminal cannot contradict pinned admission identities");
    reader = std::make_unique<GroupProgressReader>(3);
    terminal->rows[0].identity.fileId[0] = 8;
    check(ValidGroupWire(*terminal, 3) && reader->append(bytes(admission)) &&
          reader->append(bytes(frame)) && !reader->append(bytes(*terminal)) &&
          reader->provisional(0).empty(),
          "consistent replacement alias group cannot overwrite initial identity");
    reader = std::make_unique<GroupProgressReader>(3);
    terminal->rows[0] = {};
    terminal->rows[2] = {};
    terminal->rows[1].flags = 4;
    terminal->rows[1].identity.fileId[0] = 8;
    check(ValidGroupWire(*terminal, 3) && reader->append(bytes(admission)) &&
          !reader->append(bytes(*terminal)) && !reader->identity(1),
          "independently valid terminal cannot transfer admission to a fallback row");
    reader = std::make_unique<GroupProgressReader>(3);
    auto invalidAdmission = admission;
    invalidAdmission.identities[1].fileId[0] = 3;
    check(!reader->append(bytes(invalidAdmission)), "group fallback cannot claim a pinned identity");
    reader = std::make_unique<GroupProgressReader>(3);
    bool bounded = reader->append(bytes(admission));
    for (uint32_t i = 1; i <= kMaxHits; ++i) {
        frame.hit.pid = i;
        bounded = reader->append(bytes(frame)) && bounded;
    }
    check(bounded && reader->provisional(0).size() == kMaxHits &&
          reader->provisional(2).size() == kMaxHits, "group retains bounded observations per alias row");
    frame.hit.pid = kMaxHits + 1;
    check(!reader->append(bytes(frame)), "group rejects capacity overflow");
    return failures;
}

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
    auto finalStorage = std::make_unique<WireResult>();
    auto& final = *finalStorage;
    final.size = sizeof(final);
    const auto end = std::as_bytes(std::span{&final, size_t{1}});
    check(ValidWire(final), "progress terminal fixture matches existing wire validation");
    auto fragmentedStorage = std::make_unique<ScanProgressReader>();
    auto& fragmented = *fragmentedStorage;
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
    auto duplicateStorage = std::make_unique<ScanProgressReader>();
    auto& duplicate = *duplicateStorage;
    check(duplicate.append(bytes) && !duplicate.append(bytes) && duplicate.provisional().empty(),
          "progress rejects duplicate process records");
    auto invalidStorage = std::make_unique<ScanProgressReader>();
    auto& invalid = *invalidStorage;
    auto wrong = first;
    wrong.hit.creation = 0;
    check(!invalid.append(std::as_bytes(std::span{&wrong, size_t{1}})),
          "progress rejects unverified provisional process identity");
    auto badLengthStorage = std::make_unique<ScanProgressReader>();
    auto& badLength = *badLengthStorage;
    wrong = first; wrong.size = 0xffffffffu;
    check(!badLength.append(std::as_bytes(std::span{&wrong, size_t{1}})),
          "progress rejects malformed size before payload");
    auto cappedStorage = std::make_unique<ScanProgressReader>();
    auto& capped = *cappedStorage;
    bool all = true;
    for (uint32_t i = 1; i <= kMaxHits; ++i) {
        first.hit.pid = i;
        all = capped.append(std::as_bytes(std::span{&first, size_t{1}})) && all;
    }
    check(all && capped.provisional().size() == kMaxHits, "progress accepts bounded maximum observations");
    first.hit.pid = kMaxHits + 1;
    check(!capped.append(std::as_bytes(std::span{&first, size_t{1}})),
          "progress rejects records above capacity");
    auto prefixStorage = std::make_unique<ScanProgressReader>();
    auto& prefix = *prefixStorage;
    first.hit.pid = 42;
    check(prefix.append(bytes) && prefix.provisional().size() == 1, "progress accepts initial frame prefix");
    first.hit.pid = 43;
    check(prefix.append(bytes.first(bytes.size() - 1)) && prefix.incompleteRecord() &&
          prefix.provisional().size() == 1 && !prefix.terminal(),
          "partial following frame is never exposed as a second observation");
    auto oldStorage = std::make_unique<ScanProgressReader>();
    auto& old = *oldStorage;
    check(old.append(end) && old.terminal() && old.provisional().empty(),
          "progress supports final-only worker response");
    return failures + GroupProgressContractTests();
}
