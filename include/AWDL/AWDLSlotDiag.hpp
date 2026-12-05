// Measures where listener sessions actually landed in the 16-entry AWDL
// sequence.  It only records observations and never edits a session.
#pragma once
#include <stdint.h>
#include <AWDL/AWDLElection.hpp>

namespace AWDL {

constexpr unsigned kSlotSparseEntries = 4;
constexpr unsigned kSlotRunRing = 24;
constexpr unsigned kSlotEventRing = 16;

constexpr uint8_t kSlotFlagPromiscStart = 0x1;
constexpr uint8_t kSlotFlagPromiscEnd = 0x2;
constexpr uint8_t kSlotFlagStationStart = 0x4;
constexpr uint8_t kSlotFlagStationEnd = 0x8;

namespace slot_diag_detail {

// Entry index (eaw % 16) holding `at`; exposes the offset into that eaw.
inline unsigned entryIndex(const Clock &clock, uint64_t at, uint64_t *into)
{
    const uint32_t eaw = clockEawAt(clock, at, into);
    return eaw % 16;
}

// End of the eaw entry covering `at`, capped at `end`.
inline uint64_t entryEnd(const Clock &clock, uint64_t at, uint64_t end,
                         uint64_t *into)
{
    const uint64_t boundary = at - *into + clock.eawUS;
    return boundary < end ? boundary : end;
}

// Rounded entry count for a planned span, capped at the record field width.
inline uint8_t entryCount(uint64_t span, uint64_t eawUS)
{
    const uint64_t count = (span + eawUS / 2) / eawUS;
    return static_cast<uint8_t>(count > 255 ? 255 : count);
}

template <class Visit>
inline void walkEntries(const Clock &clock, uint64_t begin, uint64_t end,
                        Visit visit)
{
    uint64_t at = begin;
    for (unsigned guard = 0; at < end && guard < 64; ++guard) {
        uint64_t into = 0;
        const unsigned entry = entryIndex(clock, at, &into);
        const uint64_t finish = entryEnd(clock, at, end, &into);
        visit(entry, finish - at);
        at = finish;
    }
}

}  // namespace slot_diag_detail

struct SlotEvent {
    uint32_t ms;
    char kind;
    uint8_t arg;
};

enum SlotRx : uint8_t {
    kSlotRxAction = 0,
    kSlotRxUcastToUs = 1,
    kSlotRxGroup = 2,
};

struct SlotStats {
    uint32_t runs;
    uint64_t plannedUS;
    uint64_t coveredUS;
    uint32_t rx[3];
    uint32_t rxNoSession[3];
};

struct SlotRun {
    uint8_t slot;
    uint8_t entries;
    uint8_t bank;
    uint8_t channel;
    int32_t requestLeadUS;
    int32_t startOffUS;
    int32_t endOffUS;
    uint16_t action;
    uint16_t ucastToUs;
    uint8_t flags;
};

struct SlotDiag {
    SlotStats bank[2][16];
    SlotRun ring[kSlotRunRing];
    uint32_t ringNext;
    uint32_t runsRecorded;
    uint32_t runsNoPlan;
    uint32_t ucastPromisc;
    uint32_t ucastFiltered;
    SlotEvent events[kSlotEventRing];
    uint32_t eventNext;

    SlotEvent &nextEventCell()
    {
        SlotEvent &cell = events[eventNext % kSlotEventRing];
        ++eventNext;
        return cell;
    }

    void noteEvent(uint64_t nowUS, char kind, uint8_t arg)
    {
        SlotEvent &cell = nextEventCell();
        cell.ms = static_cast<uint32_t>(nowUS / 1000);
        cell.kind = kind;
        cell.arg = arg;
    }

    static unsigned bankFor(unsigned listenerEntries)
    {
        return listenerEntries <= kSlotSparseEntries ? 0 : 1;
    }

    SlotStats &rowFor(const Clock &clock, unsigned bankIndex, uint64_t at)
    {
        return bank[bankIndex][slot_diag_detail::entryIndex(clock, at, nullptr)];
    }

    template <typename F>
    static void forEachEntry(const Clock &clock, uint64_t begin, uint64_t end,
                             F visit)
    {
        if (clock.eawUS == 0 || end <= begin)
            return;
        slot_diag_detail::walkEntries(clock, begin, end, visit);
    }

    void recordRx(SlotStats &row, SlotRx kind, bool inSession)
    {
        ++row.rx[kind];
        if (!inSession)
            ++row.rxNoSession[kind];
    }

    void noteRx(const Clock &clock, unsigned bankIndex, uint64_t at,
                SlotRx kind, bool inSession)
    {
        if (clock.eawUS == 0 || bankIndex > 1 || kind > kSlotRxGroup)
            return;

        SlotStats &row = rowFor(clock, bankIndex, at);
        recordRx(row, kind, inSession);
    }

    SlotRun &reserveRun()
    {
        SlotRun &record = ring[ringNext % kSlotRunRing];
        ++ringNext;
        ++runsRecorded;
        return record;
    }

    static bool planValid(uint64_t plannedStart, uint64_t plannedEnd,
                          uint64_t start, uint64_t end)
    {
        return plannedStart != 0 && plannedEnd > plannedStart && end >= start;
    }

    void noteRun(const Clock &clock, unsigned bankIndex, uint8_t channel,
                 uint64_t requestedUS, uint64_t plannedStart,
                 uint64_t plannedEnd, uint64_t start, uint64_t end,
                 uint16_t action, uint16_t ucastToUs, uint8_t flags = 0)
    {
        if (!clock.eawUS || bankIndex > 1)
            return;

        if (!planValid(plannedStart, plannedEnd, start, end)) {
            ++runsNoPlan;
            return;
        }

        SlotStats *rows = bank[bankIndex];
        const unsigned first =
            slot_diag_detail::entryIndex(clock, plannedStart, nullptr);
        ++rows[first].runs;

        addEntryTime(rows, clock, plannedStart, plannedEnd, true);
        addEntryTime(rows, clock, start, end, false);

        SlotRun &record = reserveRun();

        fillRun(record, first, bankIndex, channel, requestedUS,
                plannedStart, plannedEnd, start, end, action, ucastToUs,
                flags, clock.eawUS);
    }

    void addEntryTime(SlotStats *rows, const Clock &clock, uint64_t a,
                      uint64_t b, bool planned)
    {
        forEachEntry(clock, a, b, [rows, planned](unsigned entry, uint64_t us) {
            if (planned)
                rows[entry].plannedUS += us;
            else
                rows[entry].coveredUS += us;
        });
    }

    static void fillRun(SlotRun &record, unsigned first, unsigned bankIndex,
                        uint8_t channel, uint64_t requestedUS,
                        uint64_t plannedStart, uint64_t plannedEnd,
                        uint64_t start, uint64_t end, uint16_t action,
                        uint16_t ucastToUs, uint8_t flags, uint64_t eawUS)
    {
        record.slot = static_cast<uint8_t>(first);
        record.entries = slot_diag_detail::entryCount(
            plannedEnd - plannedStart, eawUS);
        record.bank = static_cast<uint8_t>(bankIndex);
        record.channel = channel;
        record.requestLeadUS = clamp32(
            static_cast<int64_t>(plannedStart) -
            static_cast<int64_t>(requestedUS));
        record.startOffUS = clamp32(
            static_cast<int64_t>(start) -
            static_cast<int64_t>(plannedStart));
        record.endOffUS = clamp32(
            static_cast<int64_t>(end) -
            static_cast<int64_t>(plannedEnd));
        record.action = action;
        record.ucastToUs = ucastToUs;
        record.flags = flags;
    }

    static int32_t clamp32(int64_t value)
    {
        if (value > INT32_MAX)
            return INT32_MAX;
        if (value < INT32_MIN)
            return INT32_MIN;
        return static_cast<int32_t>(value);
    }
};

}  // namespace AWDL
