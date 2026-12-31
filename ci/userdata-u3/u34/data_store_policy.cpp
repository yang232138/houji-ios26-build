#include "data_store_policy.h"
#include <limits>

namespace houji34 {

const char *mode_name(Mode mode)
{
	switch (mode) {
	case Mode::NotRequested: return "not-requested";
	case Mode::DeniedUnauthorized: return "denied-unauthorized";
	case Mode::DeniedGeometry: return "denied-geometry";
	case Mode::DeniedSeedIdentity: return "denied-seed-identity";
	case Mode::DeniedIo: return "denied-io";
	case Mode::SeedOnly: return "seed-only";
	case Mode::Persistent: return "persistent";
	}
	return "unknown";
}

WindowGuard::WindowGuard(WindowOps &medium) : medium_(&medium) {}

bool WindowGuard::read(uint64_t block, uint32_t count, void *destination)
{
	if (medium_ == nullptr || destination == nullptr || count == 0)
		return false;
	if (block >= kWindowBlocks || count > kWindowBlocks - block)
		return false;
	return medium_->read(block, count, destination);
}

bool WindowGuard::write(uint64_t block, uint32_t count, const void *source)
{
	if (medium_ == nullptr || source == nullptr || count == 0)
		return false;
	/* The SHNGDATA header is block 0 and is never writable here. */
	if (block == 0)
		return false;
	if (block >= kWindowBlocks || count > kWindowBlocks - block)
		return false;
	return medium_->write(block, count, source);
}

bool WindowGuard::sync()
{
	return medium_ != nullptr && medium_->sync();
}

static bool geometry_valid(const WindowGeometry &geometry, uint64_t *window_start)
{
	constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();

	if (geometry.data_pages != kLogicalDataPages)
		return false;
	if (geometry.partition_blocks < kWindowEndOffset)
		return false;
	/* The caller's whole partition span must be representable. */
	if (geometry.partition_base > kMax - geometry.partition_blocks)
		return false;
	if (geometry.partition_base > kMax - kDataOffsetBlocks)
		return false;
	const uint64_t start = geometry.partition_base + kDataOffsetBlocks;
	if (start > kMax - (kWindowBlocks - 1))
		return false;
	*window_start = start;
	return true;
}

static bool nonzero_seed(const uint8_t seed[32])
{
	uint8_t combined = 0;
	for (unsigned i = 0; i < 32; ++i)
		combined = static_cast<uint8_t>(combined | seed[i]);
	return combined != 0;
}

Mode DataStore::open(const DataRequest &request, WindowOps *ops,
                     uint8_t *bitmap, std::size_t bitmap_bytes)
{
	overlay_ = persist::Overlay{};
	ops_ = nullptr;
	mode_ = Mode::NotRequested;
	failed_ = false;
	window_start_ = 0;

	if (!request.requested)
		return mode_;

	if (!request.write_authorized) {
		mode_ = Mode::DeniedUnauthorized;
		return mode_;
	}

	uint64_t start = 0;
	if (!geometry_valid(request.geometry, &start)) {
		mode_ = Mode::DeniedGeometry;
		return mode_;
	}
	window_start_ = start;

	if (!nonzero_seed(request.seed_sha256)) {
		mode_ = Mode::DeniedSeedIdentity;
		return mode_;
	}
	if (ops == nullptr || bitmap == nullptr || bitmap_bytes < kBitmapBytes) {
		mode_ = Mode::DeniedIo;
		failed_ = true;
		return mode_;
	}

	WindowGuard guard(*ops);
	/*
	 * reset=false is mandatory.  A valid matching overlay resumes; a blank,
	 * damaged, foreign-seed or wrong-size window is Kept and stays untouched.
	 * The guard rejects any attempted write to the SHNGDATA header block.
	 */
	const persist::Open opened = overlay_.open(
		guard, kLogicalDataPages, request.seed_sha256,
		/*ro=*/false, bitmap, /*reset=*/false);
	switch (opened) {
	case persist::Open::Resumed:
		mode_ = Mode::Persistent;
		ops_ = ops;
		break;
	case persist::Open::Kept:
	case persist::Open::Blank:
		mode_ = Mode::SeedOnly;
		break;
	case persist::Open::Fresh:
		/* Impossible with reset=false; fail closed rather than accept a format. */
	case persist::Open::Failed:
	default:
		mode_ = Mode::DeniedIo;
		failed_ = true;
		break;
	}
	return mode_;
}

bool DataStore::write_pages(uint64_t index, uint32_t count, const void *data)
{
	if (mode_ != Mode::Persistent || failed_ || ops_ == nullptr ||
	    overlay_.readOnly || !overlay_.active)
		return false;
	/* Caller argument errors do not touch the medium and do not poison the store. */
	if (data == nullptr || count == 0 || index >= kLogicalDataPages ||
	    count > kLogicalDataPages - index)
		return false;
	WindowGuard guard(*ops_);
	if (!overlay_.writeRun(guard, index, count, data)) {
		/*
		 * A run may be partially on the medium, but no bitmap bit names a
		 * page that did not reach it.  The caller must stop using the store.
		 */
		failed_ = true;
		return false;
	}
	return true;
}

bool DataStore::synchronize()
{
	if (mode_ != Mode::Persistent || failed_ || ops_ == nullptr ||
	    overlay_.readOnly || !overlay_.active)
		return false;
	WindowGuard guard(*ops_);
	if (!overlay_.flush(guard)) {
		failed_ = true;
		return false;
	}
	return true;
}

} // namespace houji34
