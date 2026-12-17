/* Bounded staging of an immutable cache carrier. The destination stays private
 * until the caller receives HOUJI_CACHE_OK and publishes the backing range. */
#ifndef HOUJI_CACHE_STREAM_H
#define HOUJI_CACHE_STREAM_H

#include <stddef.h>
#include <stdint.h>

enum houji_cache_result {
    HOUJI_CACHE_OK,
    HOUJI_CACHE_LIMIT,
    HOUJI_CACHE_TIMEOUT,
    HOUJI_CACHE_READ,
    HOUJI_CACHE_HASH,
    HOUJI_CACHE_STAGE,
};

struct houji_cache_manifest {
    uint64_t bytes;
    size_t chunk_bytes;
    size_t digest_count;
    const unsigned char (*digests)[32];
};

struct houji_cache_io {
    /* Calls are synchronous. A successful read returns up to requested bytes. */
    int (*read)(void *, uint64_t offset, void *, size_t requested, size_t *actual);
    int (*sha256)(const void *, size_t, unsigned char digest[32]);
    /* Writes to firmware-owned, unpublished backing. Never a disk write. */
    int (*stage)(void *, uint64_t offset, const void *, size_t);
    int (*within_deadline)(void *);
    void *context;
};

enum houji_cache_result houji_cache_stage(const struct houji_cache_manifest *,
    const struct houji_cache_io *, void *bounce, size_t bounce_bytes,
    uint64_t private_backing_bytes, uint64_t *completed_bytes);

/* Read one manifest chunk at its original offset. A failed result leaves the
 * destination private. verified_bytes is nonzero only after SHA-256 succeeds. */
enum houji_cache_result houji_cache_verify_chunk(const struct houji_cache_manifest *,
    const struct houji_cache_io *, size_t index, void *destination,
    size_t destination_bytes, size_t *verified_bytes);

/* A synchronous read of arbitrary volume bytes using one private chunk buffer.
 * The caller must keep the two buffers disjoint, serialize their use, and
 * discard the entire destination on any result other than HOUJI_CACHE_OK. */
enum houji_cache_result houji_cache_read_range(const struct houji_cache_manifest *,
    const struct houji_cache_io *, uint64_t offset, void *destination, size_t length,
    void *bounce, size_t bounce_bytes);

#endif
