#include "houji-cache-stream.h"

static int
valid_reader(const struct houji_cache_manifest *manifest, const struct houji_cache_io *io)
{
    return manifest != NULL && manifest->digests != NULL && manifest->bytes != 0 &&
        manifest->chunk_bytes != 0 &&
        manifest->digest_count == 1 + (manifest->bytes - 1) / manifest->chunk_bytes &&
        io != NULL && io->read != NULL && io->sha256 != NULL && io->within_deadline != NULL;
}

enum houji_cache_result
houji_cache_verify_chunk(const struct houji_cache_manifest *manifest,
    const struct houji_cache_io *io, size_t index, void *destination,
    size_t destination_bytes, size_t *verified_bytes)
{
    if (verified_bytes == NULL) {
        return HOUJI_CACHE_LIMIT;
    }
    *verified_bytes = 0;
    if (!valid_reader(manifest, io) || index >= manifest->digest_count || destination == NULL) {
        return HOUJI_CACHE_LIMIT;
    }

    uint64_t offset = (uint64_t)index * manifest->chunk_bytes;
    uint64_t remaining = manifest->bytes - offset;
    size_t length = remaining < manifest->chunk_bytes ? (size_t)remaining : manifest->chunk_bytes;
    if (length > destination_bytes) {
        return HOUJI_CACHE_LIMIT;
    }

    size_t received = 0;
    while (received < length) {
        if (!io->within_deadline(io->context)) {
            return HOUJI_CACHE_TIMEOUT;
        }
        size_t actual = 0;
        size_t requested = length - received;
        if (io->read(io->context, offset + received, (unsigned char *)destination + received,
                requested, &actual) != 0 || actual == 0 || actual > requested) {
            return HOUJI_CACHE_READ;
        }
        received += actual;
    }

    unsigned char digest[32];
    if (io->sha256(destination, length, digest) != 0) {
        return HOUJI_CACHE_HASH;
    }
    unsigned int difference = 0;
    for (size_t byte = 0; byte < sizeof(digest); ++byte) {
        difference |= digest[byte] ^ manifest->digests[index][byte];
    }
    if (difference != 0) {
        return HOUJI_CACHE_HASH;
    }
    if (!io->within_deadline(io->context)) {
        return HOUJI_CACHE_TIMEOUT;
    }
    *verified_bytes = length;
    return HOUJI_CACHE_OK;
}

enum houji_cache_result
houji_cache_read_range(const struct houji_cache_manifest *manifest,
    const struct houji_cache_io *io, uint64_t offset, void *destination, size_t length,
    void *bounce, size_t bounce_bytes)
{
    if (!valid_reader(manifest, io) || offset > manifest->bytes ||
        length > manifest->bytes - offset || (length != 0 && (destination == NULL ||
        bounce == NULL || bounce_bytes < manifest->chunk_bytes))) {
        return HOUJI_CACHE_LIMIT;
    }

    unsigned char *out = (unsigned char *)destination;
    const unsigned char *verified = (const unsigned char *)bounce;
    while (length != 0) {
        size_t index = (size_t)(offset / manifest->chunk_bytes);
        size_t within_chunk = (size_t)(offset % manifest->chunk_bytes);
        size_t chunk_length;
        enum houji_cache_result result = houji_cache_verify_chunk(manifest, io,
            index, bounce, bounce_bytes, &chunk_length);
        if (result != HOUJI_CACHE_OK) {
            return result;
        }
        size_t remaining_chunk = chunk_length - within_chunk;
        size_t transferred = length < remaining_chunk ? length : remaining_chunk;
        for (size_t byte = 0; byte < transferred; ++byte) {
            out[byte] = verified[within_chunk + byte];
        }
        out += transferred;
        offset += transferred;
        length -= transferred;
    }
    return HOUJI_CACHE_OK;
}

enum houji_cache_result
houji_cache_stage(const struct houji_cache_manifest *manifest,
    const struct houji_cache_io *io, void *bounce, size_t bounce_bytes,
    uint64_t private_backing_bytes, uint64_t *completed_bytes)
{
    if (completed_bytes == NULL) {
        return HOUJI_CACHE_LIMIT;
    }
    *completed_bytes = 0;
    if (!valid_reader(manifest, io) || io->stage == NULL || bounce == NULL ||
        manifest->bytes > private_backing_bytes || manifest->chunk_bytes > bounce_bytes) {
        return HOUJI_CACHE_LIMIT;
    }

    uint64_t offset = 0;
    for (size_t index = 0; index < manifest->digest_count; ++index) {
        size_t length;
        enum houji_cache_result result = houji_cache_verify_chunk(manifest, io,
            index, bounce, bounce_bytes, &length);
        if (result != HOUJI_CACHE_OK) {
            return result;
        }
        if (io->stage(io->context, offset, bounce, length) != 0) {
            return HOUJI_CACHE_STAGE;
        }
        offset += length;
    }

    *completed_bytes = offset;
    return HOUJI_CACHE_OK;
}
