// SPDX-License-Identifier: BSD-2-Clause-Patent
// U2 discovery is closed and hostRead4k has copied every page out of DMA.
// Serialize 7 complete logical blocks in slot order, including entry padding.
static void u311Export()
{
    constexpr unsigned size = 7 * pageBytes;
    static uint8_t snapshot[size];
    const auto &m = u2Media;
    memcpy(snapshot, u2Repeat, pageBytes);
    memcpy(snapshot+pageBytes, m.header, pageBytes);
    memcpy(snapshot+2*pageBytes, m.entries, tableBytes);
    memcpy(snapshot+4*pageBytes, m.copy, tableBytes);
    memcpy(snapshot+6*pageBytes, m.backup, pageBytes);
    static const char alphabet[] = "0123456789abcdef";
    uint8_t digest[32];
    if (usbCacheSha256(snapshot, size, digest)) return;
    char line[302], hash[65];
    for (unsigned i=0; i<32; ++i) {
        hash[i*2] = alphabet[digest[i]>>4];
        hash[i*2+1] = alphabet[digest[i]&15];
    }
    hash[64] = 0;
    // Each complete and independent copy has the existing per-line CRC.
    // One deadline covers all transfers. Never retry a failed DMA.
    uint64_t stop = 0;
    clock_interval_to_deadline(16, NSEC_PER_SEC, &stop);
    for (unsigned copy=0; copy<2 && u23UsbOk; ++copy) {
        snprintf(line,sizeof(line),"gpt311 round=%u blocks=7 bytes=%u pieces=%u sha256=%s",
                 copy,size,size/128,hash);
        u2Emit(line);
        for (unsigned n=0; n<size/128; ++n) {
            if (!u23UsbOk || mach_absolute_time()>=stop) return;
            int prefix=snprintf(line,sizeof(line),"piece round=%u index=%u hex=",copy,n);
            if (prefix<=0 || unsigned(prefix)+256>=sizeof(line)) return;
            for (unsigned j=0; j<128; ++j) {
                uint8_t b=snapshot[n*128+j];
                line[prefix+2*j]=alphabet[b>>4];
                line[prefix+2*j+1]=alphabet[b&15];
            }
            line[prefix+256]=0;
            u2Emit(line);
        }
        if (!u23UsbOk || mach_absolute_time()>=stop) return;
        snprintf(line,sizeof(line),"sealed round=%u pieces=%u",copy,size/128);
        u2Emit(line);
    }
}
