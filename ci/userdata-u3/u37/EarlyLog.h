// SPDX-License-Identifier: BSD-2-Clause-Patent
// U3.7 bounded byte ring for early U2 diagnostic frames. Storage is caller
// owned; no USB, allocator or kernel dependency lives here. Callers serialize
// append/peek/consume with their lock (IOLock in XNU, mutex in host tests).
// An append is all-or-nothing: losing even one byte marks the log overflowed
// and keeps existing bytes intact so the host strict decoder rejects the gap.
#pragma once
#include <stdint.h>
#include <stddef.h>

namespace houji37 {
constexpr uint32_t earlyLogCapacity = 256u * 1024u;

struct EarlyLog {
    uint8_t *storage;
    uint32_t capacity;
    uint64_t head;      // bytes appended (writer owns)
    uint64_t tail;      // bytes transmitted and consumed (reader owns)
    uint64_t dropped;   // bytes refused after overflow
    bool overflowed;
};

static inline void earlyLogInit(EarlyLog *log, uint8_t *storage, uint32_t capacity)
{
    log->storage = storage;
    log->capacity = capacity;
    log->head = 0;
    log->tail = 0;
    log->dropped = 0;
    log->overflowed = false;
}

static inline uint32_t earlyLogAvailable(const EarlyLog *log)
{
    const uint64_t pending = log->head - log->tail;
    return pending > log->capacity ? log->capacity : static_cast<uint32_t>(pending);
}

static inline bool earlyLogAppend(EarlyLog *log, const void *data, uint32_t length)
{
    if (!log || !log->storage || !log->capacity || (!data && length)) return false;
    if (log->overflowed) return false;
    const uint32_t available = earlyLogAvailable(log);
    if (length > log->capacity - available) {
        log->overflowed = true;
        log->dropped += length;
        return false;
    }
    const uint8_t *source = static_cast<const uint8_t *>(data);
    for (uint32_t i = 0; i < length; ++i)
        log->storage[(log->head + i) % log->capacity] = source[i];
    log->head += length;
    return true;
}

static inline uint32_t earlyLogPeek(const EarlyLog *log, void *out, uint32_t maximum)
{
    if (!log || !log->storage || !log->capacity || !out || !maximum) return 0;
    uint32_t bytes = earlyLogAvailable(log);
    if (bytes > maximum) bytes = maximum;
    uint8_t *destination = static_cast<uint8_t *>(out);
    for (uint32_t i = 0; i < bytes; ++i)
        destination[i] = log->storage[(log->tail + i) % log->capacity];
    return bytes;
}

static inline void earlyLogConsume(EarlyLog *log, uint32_t length)
{
    if (!log) return;
    const uint32_t available = earlyLogAvailable(log);
    if (length > available) length = available;
    log->tail += length;
}
} // namespace houji37
