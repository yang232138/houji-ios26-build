// SPDX-License-Identifier: BSD-2-Clause-Patent
// U3.7 read-only Data seed provider interface. No write operation exists.
#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef KERNEL
#include <libkern/libkern.h>
#else
#include <string.h>
#endif
namespace houji37 {
constexpr uint64_t seedPageBytes = 4096;
constexpr uint64_t seedPages = 1ULL << 20;
struct SeedOps {
    void *ctx;
    // Return true and fill either the immutable seed page or an all-zero page.
    bool (*read)(void *, uint64_t page, void *out);
    // Return true on success and fill the SHA-256 seed identity
    // (SHNGSEED2 for a large seed).
    bool (*identity)(void *, uint8_t out[32]);
};
static inline bool seedReady(const SeedOps *ops)
{
    return ops && ops->read && ops->identity;
}
} // namespace houji37
