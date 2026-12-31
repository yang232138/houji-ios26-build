/*
 * U3.4 Data persistent-overlay admission and write policy (host-testable).
 *
 * This is NOT an XNU driver and is not compiled into the kernel by this
 * repository change.  It defines the contracts the kernel-side RamBlock/UFS
 * adapter must satisfy before any Data write:
 *   - geometry is relative to a caller-supplied, GPT-verified unixnu partition;
 *   - no physical LBA, partition number, device GUID or seed bytes are pinned;
 *   - writes require both an explicit request and explicit authorization;
 *   - a blank/foreign/damaged overlay is never reset, formatted or initialised;
 *   - only pages of the 4 GiB logical Data volume are addressable, and the
 *     SHNGDATA header block can never be written through this API.
 *
 * The generic SHNGDATA format core is the vendored RamBlock PersistOverlay.h
 * (BSD-2-Clause-Patent); see ramblock_ref/NOTICE.md and LICENSE.
 */
#ifndef HOUJI34_DATA_STORE_POLICY_H
#define HOUJI34_DATA_STORE_POLICY_H

#include <cstddef>
#include <cstdint>
#include "ramblock_ref/PersistOverlay.h"

namespace houji34 {

constexpr uint64_t kPageBytes = 4096;
constexpr uint64_t kLogicalDataPages = 1048576;       // 4 GiB of 4 KiB pages
constexpr uint64_t kDataOffsetBlocks = 15466496;      // relative to unixnu, from U3.1 RootWindow.h
constexpr uint64_t kBitmapBlocks = 32;                // ceil(1,048,576 / 32,768)
constexpr uint64_t kWindowBlocks = 1 + kBitmapBlocks + kLogicalDataPages; // 1,048,609
constexpr uint64_t kPartSizeBlocks = 16777216;        // unixnu partition window
constexpr uint64_t kBitmapBytes = kBitmapBlocks * kPageBytes;
constexpr uint64_t kWindowEndOffset = kDataOffsetBlocks + kWindowBlocks;

static_assert(kPageBytes == persist::kBlock, "page size must match RamBlock format");
static_assert(kBitmapBlocks ==
              (kLogicalDataPages + 8ULL * kPageBytes - 1) / (8ULL * kPageBytes),
              "bitmap block count");
static_assert(kWindowBlocks == 1 + kBitmapBlocks + kLogicalDataPages, "window block count");
static_assert(kWindowEndOffset <= kPartSizeBlocks, "Data window must fit the unixnu partition");
static_assert(kBitmapBytes == 131072, "bitmap buffer size");

enum class Mode {
	NotRequested = 0,
	DeniedUnauthorized,
	DeniedGeometry,
	DeniedSeedIdentity,
	DeniedIo,
	SeedOnly,
	Persistent
};

const char *mode_name(Mode mode);

struct WindowGeometry {
	uint64_t partition_base = 0;     // supplied by the caller after dual-GPT/pin verification
	uint64_t partition_blocks = 0;   // caller-supplied partition length, in 4 KiB blocks
	uint64_t data_pages = kLogicalDataPages;
};

struct DataRequest {
	bool requested = false;          // boot configuration explicitly requests persistent Data
	bool write_authorized = false;   // kernel-side verification/authorization has completed
	WindowGeometry geometry{};
	uint8_t seed_sha256[32] = {};    // SHA-256 of the exact embedded seed; never a device identity
};

/* Host-side shape of the future NativeRamBlock/uniXNU UFS window operations. */
class WindowOps {
public:
	virtual ~WindowOps() = default;
	virtual bool read(uint64_t block, uint32_t count, void *destination) = 0;
	virtual bool write(uint64_t block, uint32_t count, const void *source) = 0;
	virtual bool sync() = 0;
};

/*
 * Bounds and write-protection guard for window-relative block callbacks.
 * Block 0 is the SHNGDATA header and is never writable through this guard;
 * reads and writes must lie wholly inside the 1,048,609-block window.
 */
class WindowGuard {
public:
	explicit WindowGuard(WindowOps &medium);
	bool read(uint64_t block, uint32_t count, void *destination);
	bool write(uint64_t block, uint32_t count, const void *source);
	bool sync();

private:
	WindowOps *medium_;
};

/*
 * Open/admit policy.  open() never calls reset/format.  It returns:
 *   NotRequested       no request: no callbacks, no writes
 *   DeniedUnauthorized request without kernel authorization: no callbacks, no writes
 *   DeniedGeometry     caller geometry outside the fixed 4 GiB window: no callbacks
 *   DeniedSeedIdentity all-zero seed identity is rejected: no callbacks
 *   DeniedIo           missing buffer/ops, read failure, or an impossible Fresh result
 *   SeedOnly           blank, foreign-seed, wrong-size, damaged or kept window; untouched
 *   Persistent         matching, valid SHNGDATA header and bitmap resumed
 */
class DataStore {
public:
	Mode open(const DataRequest &request, WindowOps *ops, uint8_t *bitmap, std::size_t bitmap_bytes);

	/* Only Persistent and not failed; only pages [0, 1,048,576); bit 0 block never written. */
	bool write_pages(uint64_t index, uint32_t count, const void *data);
	bool synchronize();

	Mode mode() const { return mode_; }
	bool failed() const { return failed_; }
	uint64_t window_start() const { return window_start_; }
	uint64_t present_pages() const { return overlay_.present; }
	uint64_t generation() const { return overlay_.generation; }

private:
	persist::Overlay overlay_{};
	WindowOps *ops_ = nullptr;
	Mode mode_ = Mode::NotRequested;
	bool failed_ = false;
	uint64_t window_start_ = 0;
};

} // namespace houji34

#endif
