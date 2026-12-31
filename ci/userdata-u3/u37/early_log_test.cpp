// Host test of the U3.7 bounded early-log ring (no kernel, UFS or USB).
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include "EarlyLog.h"

using namespace houji37;

int main()
{
    static_assert(earlyLogCapacity == 256u * 1024u, "early log bound");
    static uint8_t storage[earlyLogCapacity];
    EarlyLog log{};
    earlyLogInit(&log, storage, sizeof storage);
    assert(earlyLogAvailable(&log) == 0);

    // Fill exactly to capacity across two chunks; data that wraps is intact.
    std::vector<uint8_t> source(earlyLogCapacity);
    for (uint32_t i = 0; i < source.size(); ++i) source[i] = uint8_t((i * 37 + 11) & 0xff);
    assert(earlyLogAppend(&log, source.data(), 100000));
    assert(earlyLogAppend(&log, source.data() + 100000, source.size() - 100000));
    assert(log.head == source.size() && log.tail == 0 && !log.overflowed);
    assert(earlyLogAvailable(&log) == source.size());

    // One byte more is refused atomically: head unchanged, overflow recorded.
    const uint8_t extra = 0xEE;
    assert(!earlyLogAppend(&log, &extra, 1));
    assert(log.head == source.size() && log.overflowed && log.dropped == 1);
    assert(!earlyLogAppend(&log, source.data(), 1));

    // Consumer reads in chunks smaller than the ring and wraps around.
    std::vector<uint8_t> got;
    uint8_t chunk[777];
    for (;;) {
        const uint32_t n = earlyLogPeek(&log, chunk, sizeof chunk);
        if (!n) break;
        got.insert(got.end(), chunk, chunk + n);
        earlyLogConsume(&log, n);
    }
    assert(got == source && log.tail == source.size() && earlyLogAvailable(&log) == 0);

    // Consume more than available is clamped; a fresh log works after init.
    earlyLogInit(&log, storage, sizeof storage);
    assert(earlyLogAppend(&log, "abc", 3));
    assert(earlyLogPeek(&log, chunk, 2) == 2 && chunk[0] == 'a' && chunk[1] == 'b');
    earlyLogConsume(&log, 99);
    assert(log.head == 3 && log.tail == 3 && earlyLogAvailable(&log) == 0);
    assert(earlyLogAppend(&log, "X", 1) && earlyLogPeek(&log, chunk, 1) == 1 && chunk[0] == 'X');
    earlyLogConsume(&log, 1);

    // Wrap-around with small capacity: consume some, append new data, verify.
    uint8_t small[16];
    EarlyLog tiny{};
    earlyLogInit(&tiny, small, sizeof small);
    assert(earlyLogAppend(&tiny, "0123456789", 10));
    assert(earlyLogPeek(&tiny, chunk, 4) == 4 && !memcmp(chunk, "0123", 4));
    earlyLogConsume(&tiny, 4);
    assert(earlyLogAppend(&tiny, "abcdefgh", 8)); // 6 + 8 = 14 <= 16
    uint8_t wrapped[14];
    assert(earlyLogPeek(&tiny, wrapped, sizeof wrapped) == 14);
    assert(!memcmp(wrapped, "456789abcdefgh", 14));
    // Non-power-of-two capacity must also work.
    uint8_t odd[10];
    EarlyLog o{};
    earlyLogInit(&o, odd, sizeof odd);
    assert(earlyLogAppend(&o, "0123456789", 10));
    earlyLogConsume(&o, 7);
    assert(earlyLogAppend(&o, "xyz", 3));
    uint8_t t[3];
    assert(earlyLogPeek(&o, t, 3) == 3 && !memcmp(t, "789", 3));
    earlyLogConsume(&o, 3);
    assert(earlyLogPeek(&o, t, 3) == 3 && !memcmp(t, "xyz", 3));

    // Invalid inputs are refused without touching state.
    EarlyLog bad{};
    assert(!earlyLogAppend(&bad, "x", 1));
    assert(earlyLogPeek(&bad, chunk, 1) == 0);
    assert(!earlyLogAppend(&tiny, nullptr, 1));

    puts("PASS: U3.7 EarlyLog boundary, atomic overflow, wrap-around and non-power-of-two capacity");
    return 0;
}
