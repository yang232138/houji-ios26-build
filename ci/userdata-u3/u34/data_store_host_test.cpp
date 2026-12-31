/* Host tests for the U3.4 Data overlay admission/write policy.
 * Synthetic sparse medium only; no image, partition, UFS or NANDFlash is used.
 */
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <vector>
#include "data_store_policy.h"

using namespace houji34;

static int checks;
static int failures;

#define CHECK(condition) do { \
	++checks; \
	if (!(condition)) { \
		++failures; \
		std::printf("FAIL %s:%d: %s\n", __func__, __LINE__, #condition); \
	} \
} while (0)

struct SparseMedium final : WindowOps {
	std::map<uint64_t, std::vector<uint8_t>> blocks;
	uint8_t fill = 0xA5;
	uint64_t reads = 0, writes = 0, syncs = 0;
	uint64_t read_blocks = 0, written_blocks = 0;
	uint64_t fail_read_call = UINT64_MAX;
	uint64_t fail_write_call = UINT64_MAX;
	uint64_t fail_sync_call = UINT64_MAX;
	bool bad_access = false;
	std::vector<uint64_t> written_block_ids;

	bool read(uint64_t block, uint32_t count, void *destination) override
	{
		const uint64_t call = reads++;
		if (call == fail_read_call)
			return false;
		if (destination == nullptr || count == 0 || block >= kWindowBlocks ||
		    count > kWindowBlocks - block) {
			bad_access = true;
			return false;
		}
		for (uint32_t i = 0; i < count; ++i) {
			auto it = blocks.find(block + i);
			uint8_t *out = static_cast<uint8_t *>(destination) + static_cast<uint64_t>(i) * kPageBytes;
			if (it == blocks.end())
				std::memset(out, fill, kPageBytes);
			else
				std::memcpy(out, it->second.data(), kPageBytes);
		}
		read_blocks += count;
		return true;
	}

	bool write(uint64_t block, uint32_t count, const void *source) override
	{
		const uint64_t call = writes++;
		if (call == fail_write_call)
			return false;
		if (source == nullptr || count == 0 || block >= kWindowBlocks ||
		    count > kWindowBlocks - block) {
			bad_access = true;
			return false;
		}
		for (uint32_t i = 0; i < count; ++i) {
			const uint8_t *in = static_cast<const uint8_t *>(source) + static_cast<uint64_t>(i) * kPageBytes;
			blocks[block + i] = std::vector<uint8_t>(in, in + kPageBytes);
			written_block_ids.push_back(block + i);
		}
		written_blocks += count;
		return true;
	}

	bool sync() override
	{
		const uint64_t call = syncs++;
		return call != fail_sync_call;
	}
};

static std::vector<uint8_t> zero_block()
{
	return std::vector<uint8_t>(kPageBytes, 0);
}

static void fill_seed(uint8_t seed[32], uint8_t first = 1)
{
	for (unsigned i = 0; i < 32; ++i)
		seed[i] = static_cast<uint8_t>(first + i);
}

static DataRequest valid_request(uint64_t base = 1000000)
{
	DataRequest request;
	request.requested = true;
	request.write_authorized = true;
	request.geometry.partition_base = base;
	request.geometry.partition_blocks = kPartSizeBlocks;
	request.geometry.data_pages = kLogicalDataPages;
	fill_seed(request.seed_sha256);
	return request;
}

static std::vector<uint8_t> make_header(const uint8_t seed[32], uint64_t pages = kLogicalDataPages,
                                        uint64_t generation = 1)
{
	std::vector<uint8_t> header(kPageBytes, 0);
	persist::encodeHeader(header.data(), pages, seed, generation);
	return header;
}

static void install_header_and_zero_bitmap(SparseMedium &medium, const uint8_t seed[32],
                                           uint64_t generation = 1)
{
	medium.blocks[0] = make_header(seed, kLogicalDataPages, generation);
	for (uint64_t b = 1; b <= kBitmapBlocks; ++b)
		medium.blocks[b] = zero_block();
}

static void set_bitmap_bit(SparseMedium &medium, uint64_t page)
{
	const uint64_t per_block = 8ULL * kPageBytes;
	const uint64_t block = 1 + page / per_block;
	const uint64_t in_block = page % per_block;
	if (medium.blocks.find(block) == medium.blocks.end())
		medium.blocks[block] = zero_block();
	medium.blocks[block][in_block / 8] |= static_cast<uint8_t>(1u << (in_block % 8));
}

static void set_page(SparseMedium &medium, uint64_t page, uint8_t value)
{
	std::vector<uint8_t> content(kPageBytes, value);
	medium.blocks[persist::pageBlock(kLogicalDataPages, page)] = content;
}

static std::vector<uint8_t> page_content(uint8_t value)
{
	return std::vector<uint8_t>(kPageBytes, value);
}

static bool wrote_header(const SparseMedium &medium)
{
	for (uint64_t block : medium.written_block_ids)
		if (block == 0)
			return true;
	return false;
}

static void test_constants_and_mode_names()
{
	CHECK(kPageBytes == 4096);
	CHECK(kLogicalDataPages == 1048576);
	CHECK(kDataOffsetBlocks == 15466496);
	CHECK(kBitmapBlocks == 32);
	CHECK(kWindowBlocks == 1048609);
	CHECK(kWindowEndOffset == 16515105);
	CHECK(kPartSizeBlocks == 16777216);
	CHECK(kBitmapBytes == 131072);
	CHECK(std::strcmp(mode_name(Mode::NotRequested), "not-requested") == 0);
	CHECK(std::strcmp(mode_name(Mode::DeniedUnauthorized), "denied-unauthorized") == 0);
	CHECK(std::strcmp(mode_name(Mode::DeniedGeometry), "denied-geometry") == 0);
	CHECK(std::strcmp(mode_name(Mode::DeniedSeedIdentity), "denied-seed-identity") == 0);
	CHECK(std::strcmp(mode_name(Mode::DeniedIo), "denied-io") == 0);
	CHECK(std::strcmp(mode_name(Mode::SeedOnly), "seed-only") == 0);
	CHECK(std::strcmp(mode_name(Mode::Persistent), "persistent") == 0);
}

static void test_not_requested_and_unauthorized_do_no_io()
{
	SparseMedium medium;
	std::vector<uint8_t> bitmap(kBitmapBytes, 0);
	DataStore store;
	DataRequest request = valid_request();

	request.requested = false;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::NotRequested);
	CHECK(medium.reads == 0 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.write_pages(0, 1, page_content(0x11).data()));
	CHECK(!store.synchronize());
	CHECK(medium.reads == 0 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.failed());

	request = valid_request();
	request.write_authorized = false;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::DeniedUnauthorized);
	CHECK(medium.reads == 0 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.write_pages(0, 1, page_content(0x11).data()));
	CHECK(!store.synchronize());
	CHECK(medium.reads == 0 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.failed());
}

static void test_admission_and_geometry_bounds()
{
	SparseMedium medium;
	std::vector<uint8_t> bitmap(kBitmapBytes, 0);
	DataStore store;
	DataRequest base = valid_request();

	DataRequest request = base;
	request.geometry.partition_blocks = kWindowEndOffset - 1;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::DeniedGeometry);
	CHECK(medium.reads == 0 && medium.writes == 0);
	CHECK(!store.failed());

	request = base;
	request.geometry.data_pages = kLogicalDataPages + 1;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::DeniedGeometry);
	CHECK(medium.reads == 0 && medium.writes == 0);

	request = base;
	request.geometry.data_pages = kLogicalDataPages - 1;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::DeniedGeometry);
	CHECK(medium.reads == 0 && medium.writes == 0);

	/* Exactly the end of the window is allowed as a partition length. */
	request = base;
	request.geometry.partition_blocks = kWindowEndOffset;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::SeedOnly);
	CHECK(store.window_start() == base.geometry.partition_base + kDataOffsetBlocks);
	CHECK(medium.reads == 1 && medium.writes == 0);

	/* base + partition span would overflow uint64. */
	request = base;
	request.geometry.partition_blocks = kWindowEndOffset;
	request.geometry.partition_base = std::numeric_limits<uint64_t>::max() - kWindowEndOffset + 1;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::DeniedGeometry);
	CHECK(medium.reads == 1 && medium.writes == 0);

	request = base;
	/* A valid manifest is not checked against a hard-coded device LBA. */
	request.geometry.partition_base = 4096;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::SeedOnly);
	CHECK(store.window_start() == 4096 + kDataOffsetBlocks);

	request = base;
	std::memset(request.seed_sha256, 0, sizeof(request.seed_sha256));
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::DeniedSeedIdentity);
	CHECK(medium.reads == 2 && medium.writes == 0);
	CHECK(medium.bad_access == false);

	/* A real seed identity but missing ops/bitmap must fail closed without I/O. */
	request = base;
	CHECK(store.open(request, nullptr, bitmap.data(), bitmap.size()) == Mode::DeniedIo);
	CHECK(store.failed());
	CHECK(store.open(request, &medium, nullptr, 0) == Mode::DeniedIo);
	CHECK(store.open(request, &medium, bitmap.data(), kBitmapBytes - 1) == Mode::DeniedIo);
	CHECK(medium.reads == 2 && medium.writes == 0);
}

static void test_valid_empty_overlay_and_writes()
{
	SparseMedium medium;
	DataRequest request = valid_request(1234);
	install_header_and_zero_bitmap(medium, request.seed_sha256, 7);
	const std::vector<uint8_t> header_before = medium.blocks[0];
	std::vector<uint8_t> bitmap(kBitmapBytes, 0xCC);
	DataStore store;

	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::Persistent);
	CHECK(store.mode() == Mode::Persistent);
	CHECK(!store.failed());
	CHECK(store.window_start() == 1234 + kDataOffsetBlocks);
	CHECK(store.generation() == 7);
	CHECK(store.present_pages() == 0);
	CHECK(medium.reads == 1 + kBitmapBlocks);
	CHECK(medium.writes == 0 && medium.syncs == 0);
	CHECK(medium.blocks[0] == header_before);
	CHECK(!wrote_header(medium));
	CHECK(medium.bad_access == false);

	const std::vector<uint8_t> page0 = page_content(0x11);
	CHECK(store.write_pages(0, 1, page0.data()));
	CHECK(medium.writes == 2); /* page block, then its bitmap block */
	CHECK(medium.written_block_ids.size() == 2);
	CHECK(medium.written_block_ids[0] == persist::pageBlock(kLogicalDataPages, 0));
	CHECK(medium.written_block_ids[1] == 1);
	CHECK(medium.blocks[persist::pageBlock(kLogicalDataPages, 0)] == page0);
	CHECK((medium.blocks[1][0] & 1u) == 1u);
	CHECK(store.present_pages() == 1);
	CHECK(medium.blocks[0] == header_before);
	CHECK(!wrote_header(medium));

	/* Overwriting an already present page writes only the page, not the bitmap. */
	const std::vector<uint8_t> page0b = page_content(0x22);
	CHECK(store.write_pages(0, 1, page0b.data()));
	CHECK(medium.writes == 3 && medium.written_block_ids.size() == 3);
	CHECK(medium.written_block_ids[2] == persist::pageBlock(kLogicalDataPages, 0));
	CHECK(medium.blocks[persist::pageBlock(kLogicalDataPages, 0)] == page0b);
	CHECK(store.present_pages() == 1);

	CHECK(store.synchronize());
	CHECK(medium.syncs == 1);
	CHECK(medium.blocks[0] == header_before);
	CHECK(!wrote_header(medium));
	CHECK(store.generation() == 7);
}

static void test_existing_overlay_resumes()
{
	SparseMedium medium;
	DataRequest request = valid_request(7777);
	install_header_and_zero_bitmap(medium, request.seed_sha256, 42);
	set_bitmap_bit(medium, 5);
	set_page(medium, 5, 0x5A);
	set_bitmap_bit(medium, kLogicalDataPages - 1);
	set_page(medium, kLogicalDataPages - 1, 0xA5);
	const std::vector<uint8_t> header_before = medium.blocks[0];
	std::vector<uint8_t> bitmap(kBitmapBytes, 0);
	DataStore store;

	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::Persistent);
	CHECK(store.generation() == 42);
	CHECK(store.present_pages() == 2);
	CHECK(medium.reads == 1 + kBitmapBlocks);
	CHECK(medium.writes == 0 && medium.syncs == 0);
	CHECK(!wrote_header(medium));

	/* Last logical page is pageBlock 1,048,608, the last window block. */
	const std::vector<uint8_t> last = page_content(0xA5);
	CHECK(store.write_pages(kLogicalDataPages - 1, 1, last.data()));
	CHECK(medium.writes == 1);
	CHECK(medium.written_block_ids.size() == 1);
	CHECK(medium.written_block_ids[0] == persist::pageBlock(kLogicalDataPages, kLogicalDataPages - 1));
	CHECK(medium.written_block_ids[0] == kWindowBlocks - 1);
	CHECK(store.present_pages() == 2);
	CHECK(store.write_pages(kLogicalDataPages, 1, last.data()) == false);
	CHECK(store.write_pages(kLogicalDataPages - 1, 2, last.data()) == false);
	CHECK(medium.writes == 1); /* bounds failure did not reach the medium */
	CHECK(medium.blocks[0] == header_before);
	CHECK(!wrote_header(medium));
}

static void test_blank_damaged_foreign_and_wrong_size_never_initialize()
{
	std::vector<uint8_t> bitmap(kBitmapBytes, 0xCC);
	DataRequest request = valid_request();
	DataStore store;
	SparseMedium medium;
	const std::vector<uint8_t> page = page_content(0x33);

	/* Never-written medium: header blank. */
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::SeedOnly);
	CHECK(store.mode() == Mode::SeedOnly);
	CHECK(medium.reads == 1 && medium.writes == 0 && medium.syncs == 0);
	CHECK(store.present_pages() == 0);
	CHECK(!store.write_pages(0, 1, page.data()));
	CHECK(!store.synchronize());
	CHECK(medium.reads == 1 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.failed());
	CHECK(medium.blocks.find(0) == medium.blocks.end());
	CHECK(!wrote_header(medium));

	/* All-zero header block: also blank. */
	medium = SparseMedium{};
	medium.blocks[0] = zero_block();
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::SeedOnly);
	CHECK(medium.reads == 1 && medium.writes == 0 && medium.syncs == 0);
	CHECK(medium.blocks[0] == zero_block());
	CHECK(!store.write_pages(0, 1, page.data()));

	/* Damaged magic, version or CRC. */
	medium = SparseMedium{};
	medium.blocks[0] = make_header(request.seed_sha256);
	medium.blocks[0][61] ^= 0x01; /* CRC byte */
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::SeedOnly);
	CHECK(medium.reads == 1 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.write_pages(0, 1, page.data()));
	CHECK(medium.writes == 0);

	medium = SparseMedium{};
	medium.blocks[0] = make_header(request.seed_sha256);
	medium.blocks[0][0] = 'X';
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::SeedOnly);
	CHECK(medium.reads == 1 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.write_pages(0, 1, page.data()));

	/* Valid header, but for a foreign seed. */
	medium = SparseMedium{};
	uint8_t foreign_seed[32];
	fill_seed(foreign_seed, 0x80);
	medium.blocks[0] = make_header(foreign_seed);
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::SeedOnly);
	CHECK(medium.reads == 1 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.write_pages(0, 1, page.data()));
	CHECK(medium.writes == 0);

	/* Valid seed but wrong logical page count. */
	medium = SparseMedium{};
	medium.blocks[0] = make_header(request.seed_sha256, kLogicalDataPages / 2);
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::SeedOnly);
	CHECK(medium.reads == 1 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.write_pages(0, 1, page.data()));
	CHECK(medium.writes == 0);

	/* Header read failure and bitmap read failure: denied, never formatted. */
	medium = SparseMedium{};
	medium.fail_read_call = 0;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::DeniedIo);
	CHECK(store.failed());
	CHECK(medium.reads == 1 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.write_pages(0, 1, page.data()));

	medium = SparseMedium{};
	install_header_and_zero_bitmap(medium, request.seed_sha256);
	medium.fail_read_call = 1;
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::DeniedIo);
	CHECK(store.failed());
	CHECK(medium.reads == 2 && medium.writes == 0 && medium.syncs == 0);
	CHECK(!store.write_pages(0, 1, page.data()));
	CHECK(medium.blocks.find(0) != medium.blocks.end());
	CHECK(medium.blocks[0] == make_header(request.seed_sha256));
	CHECK(!wrote_header(medium));
	CHECK(medium.bad_access == false);
}

static void test_write_bounds_and_guard()
{
	SparseMedium guard_medium;
	std::vector<uint8_t> block(kPageBytes, 0x77);
	std::vector<uint8_t> out(kPageBytes, 0);
	WindowGuard guard(guard_medium);
	CHECK(!guard.write(0, 1, block.data())); /* SHNGDATA header protected */
	CHECK(guard_medium.writes == 0);
	CHECK(!guard.write(0, 2, block.data()));
	CHECK(guard_medium.writes == 0);
	CHECK(guard.write(1, 1, block.data()));
	CHECK(guard_medium.writes == 1);
	CHECK(guard_medium.written_block_ids.size() == 1 && guard_medium.written_block_ids[0] == 1);
	CHECK(guard.write(kWindowBlocks - 1, 1, block.data())); /* last page block, page 1,048,575 */
	CHECK(guard_medium.writes == 2);
	CHECK(!guard.write(kWindowBlocks, 1, block.data()));
	CHECK(!guard.write(kWindowBlocks - 1, 2, block.data()));
	CHECK(!guard.write(1, 0, block.data()));
	CHECK(!guard.write(1, 1, nullptr));
	CHECK(!guard.write(UINT64_MAX, 1, block.data()));
	CHECK(!guard.read(kWindowBlocks, 1, out.data()));
	CHECK(!guard.read(0, kWindowBlocks + 1, out.data()));
	CHECK(!guard.read(0, 0, out.data()));
	CHECK(!guard.read(kWindowBlocks - 1, 2, out.data()));
	CHECK(guard.read(0, 1, out.data()));
	CHECK(guard.read(kWindowBlocks - 1, 1, out.data()));
	CHECK(guard_medium.bad_access == false);
	CHECK(!wrote_header(guard_medium));

	SparseMedium medium;
	DataRequest request = valid_request();
	install_header_and_zero_bitmap(medium, request.seed_sha256);
	std::vector<uint8_t> bitmap(kBitmapBytes, 0);
	DataStore store;
	const std::vector<uint8_t> page = page_content(0x44);
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::Persistent);
	const uint64_t writes_before = medium.writes;
	CHECK(!store.write_pages(kLogicalDataPages, 1, page.data()));
	CHECK(!store.write_pages(kLogicalDataPages - 1, 2, page.data()));
	CHECK(!store.write_pages(UINT64_MAX, 1, page.data()));
	CHECK(!store.write_pages(0, 0, page.data()));
	CHECK(!store.write_pages(0, 1, nullptr));
	CHECK(medium.writes == writes_before);
	CHECK(!store.failed()); /* argument rejection does not poison the store */
	CHECK(store.write_pages(0, 1, page.data()));
	CHECK(store.present_pages() == 1);
	CHECK(store.write_pages(kLogicalDataPages - 1, 1, page.data()));
	CHECK(store.present_pages() == 2);
	CHECK(!store.write_pages(kLogicalDataPages - 1, 2, page.data()));
	CHECK(!wrote_header(medium));
}

static void test_write_and_sync_failures_poison_store()
{
	DataRequest request = valid_request();
	const std::vector<uint8_t> page = page_content(0x66);
	std::vector<uint8_t> bitmap(kBitmapBytes, 0);
	DataStore store;
	std::vector<uint8_t> header_before;

	/* Page write fails: no bitmap commitment, store poisoned, retry refused. */
	SparseMedium medium;
	install_header_and_zero_bitmap(medium, request.seed_sha256, 3);
	header_before = medium.blocks[0];
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::Persistent);
	medium.fail_write_call = medium.writes; /* first write */
	CHECK(!store.write_pages(0, 1, page.data()));
	CHECK(store.failed());
	CHECK(medium.writes == 1);
	CHECK(medium.written_block_ids.empty());
	CHECK(store.present_pages() == 0);
	CHECK(!store.write_pages(1, 1, page.data()));
	CHECK(medium.writes == 1);
	CHECK(!store.synchronize());
	CHECK(medium.syncs == 0);
	CHECK(medium.blocks[0] == header_before);
	CHECK(!wrote_header(medium));

	/* Page write succeeds, bitmap write fails: no new durable bit; stop. */
	medium = SparseMedium{};
	install_header_and_zero_bitmap(medium, request.seed_sha256, 4);
	header_before = medium.blocks[0];
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::Persistent);
	medium.fail_write_call = medium.writes + 1; /* second write = bitmap block 1 */
	CHECK(!store.write_pages(0, 1, page.data()));
	CHECK(store.failed());
	CHECK(medium.writes == 2);
	CHECK(medium.written_block_ids.size() == 1);
	CHECK(medium.written_block_ids[0] == persist::pageBlock(kLogicalDataPages, 0));
	CHECK(store.present_pages() == 1); /* in-memory bit may be ahead; no more use */
	CHECK((medium.blocks[1][0] & 1u) == 0u);
	CHECK(!store.write_pages(1, 1, page.data()));
	CHECK(medium.writes == 2);
	CHECK(!store.synchronize());
	CHECK(medium.syncs == 0);
	CHECK(medium.blocks[0] == header_before);
	CHECK(!wrote_header(medium));

	/* Successful writes, then a failed synchronize: poison and stop. */
	medium = SparseMedium{};
	install_header_and_zero_bitmap(medium, request.seed_sha256, 5);
	header_before = medium.blocks[0];
	CHECK(store.open(request, &medium, bitmap.data(), bitmap.size()) == Mode::Persistent);
	CHECK(store.write_pages(2, 1, page.data()));
	CHECK(store.present_pages() == 1);
	medium.fail_sync_call = medium.syncs;
	CHECK(!store.synchronize());
	CHECK(store.failed());
	CHECK(medium.syncs == 1);
	CHECK(!store.write_pages(3, 1, page.data()));
	CHECK(!store.synchronize());
	CHECK(medium.syncs == 1);
	CHECK(medium.blocks[0] == header_before);
	CHECK(!wrote_header(medium));
	CHECK(medium.bad_access == false);
}

int main()
{
	std::puts("U3.4 DataStore policy host tests (synthetic sparse window; no real device)");
	test_constants_and_mode_names();
	test_not_requested_and_unauthorized_do_no_io();
	test_admission_and_geometry_bounds();
	test_valid_empty_overlay_and_writes();
	test_existing_overlay_resumes();
	test_blank_damaged_foreign_and_wrong_size_never_initialize();
	test_write_bounds_and_guard();
	test_write_and_sync_failures_poison_store();
	std::printf("data_store checks=%d failures=%d\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
