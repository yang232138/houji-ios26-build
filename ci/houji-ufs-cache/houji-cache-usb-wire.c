#include "houji-cache-usb-wire.h"

enum { FrameBytes = 24, ChunkBytes = 256 * 1024 };

static void put32(uint8_t *buffer, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) {
        buffer[i] = (uint8_t)(value >> (8 * i));
    }
}

static uint32_t get32(const uint8_t *buffer)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        value |= (uint32_t)buffer[i] << (8 * i);
    }
    return value;
}

int houji_cache_usb_within_deadline(void *context)
{
    struct houji_cache_usb_wire *wire = (struct houji_cache_usb_wire *)context;
    return wire && !wire->failed && wire->within_deadline && wire->within_deadline(wire->transport);
}

static struct houji_cache_usb_transfer_report
transfer(struct houji_cache_usb_wire *wire, uint8_t *buffer, size_t length, int send)
{
    struct houji_cache_usb_transfer_report report = {0, HOUJI_USB_TRANSFER_OK};
    while (length) {
        if (!houji_cache_usb_within_deadline(wire)) {
            report.result = HOUJI_USB_TRANSFER_DEADLINE;
            return report;
        }
        size_t actual = 0;
        int result = send ? wire->transmit(wire->transport, buffer, length, &actual)
                          : wire->receive(wire->transport, buffer, length, &actual);
        if (result != 0) {
            report.result = result;
            return report;
        }
        if (!actual || actual > length) {
            report.result = actual ? HOUJI_USB_TRANSFER_INVALID_COUNT : HOUJI_USB_TRANSFER_NO_BYTES;
            return report;
        }
        report.bytes += actual;
        buffer += actual;
        length -= actual;
    }
    if (!houji_cache_usb_within_deadline(wire)) {
        report.result = HOUJI_USB_TRANSFER_DEADLINE;
    }
    return report;
}

#ifdef A31_DUAL
#include "a31_frames.inc"
#endif
int houji_cache_usb_read(void *context, uint64_t offset, void *data, size_t length, size_t *actual)
{
    if (!actual) {
        return -1;
    }
    *actual = 0;
    struct houji_cache_usb_wire *wire = (struct houji_cache_usb_wire *)context;
    if (!wire || !wire->transmit || !wire->receive || !data || length != ChunkBytes ||
        offset % ChunkBytes || offset > wire->volume_bytes || length > wire->volume_bytes - offset ||
        !houji_cache_usb_within_deadline(wire)) {
        return -1;
    }

#ifdef A31_DUAL
    if (!wire->active || wire->ack_pending || wire->last_id==UINT32_MAX ||
        wire->role>1 || wire->source_error) { wire->failed=1; return -1; }
#endif
    wire->ack_pending = 0;
    uint32_t id = ++wire->last_id;
    if (!id) {
        id = ++wire->last_id;
    }
    const uint32_t low = (uint32_t)offset;
    const uint32_t high = (uint32_t)(offset >> 32);
    struct houji_cache_usb_read_report report = {
        id, {0, HOUJI_USB_TRANSFER_NOT_STARTED}, {0, HOUJI_USB_TRANSFER_NOT_STARTED},
        {0, HOUJI_USB_TRANSFER_NOT_STARTED}, 0
    };
    uint8_t frame[FrameBytes] = {'H', 'C', 'R', '1'};
    put32(frame + 4, id);
    put32(frame + 8, low);
    put32(frame + 12, high);
    put32(frame + 16, ChunkBytes);
#ifdef A31_DUAL
    uint8_t extended[88];
    a31_encode(wire,frame,extended);
    report.request = transfer(wire, extended, sizeof(extended), 1);
    if (report.request.result == HOUJI_USB_TRANSFER_OK) {
        report.header = transfer(wire,extended,sizeof(extended),0);
        if (report.header.result == HOUJI_USB_TRANSFER_OK) {
            frame[2]='S';
            uint8_t expected[88];
            a31_encode(wire,frame,expected);
            report.header_valid = a31_equal(expected,extended,88);
            if (!report.header_valid && wire->role==1) {
                put32(expected+80,0);
                put32(expected+84,2);
                if (a31_equal(expected,extended,88)) {
                    wire->source_error=1;
                    return -1;
                }
            }
        }
    }
#else
    report.request = transfer(wire, frame, sizeof(frame), 1);
    if (report.request.result == HOUJI_USB_TRANSFER_OK) {
        report.header = transfer(wire, frame, sizeof(frame), 0);
    }
    if (report.header.result == HOUJI_USB_TRANSFER_OK) {
        report.header_valid = frame[0] == 'H' && frame[1] == 'C' && frame[2] == 'S' && frame[3] == '1' &&
            get32(frame + 4) == id && get32(frame + 8) == low && get32(frame + 12) == high &&
            get32(frame + 16) == ChunkBytes && get32(frame + 20) == 0;
    }
#endif
    if (report.header_valid) {
        report.data = transfer(wire, (uint8_t *)data, length, 0);
    }
    if (wire->first_read.id == 0) {
        wire->first_read = report;
    }
    if (report.data.result != HOUJI_USB_TRANSFER_OK) {
        wire->failed = 1;
        return -1;
    }
    wire->last_offset = offset;
    wire->ack_pending = 1;
    *actual = length;
    return 0;
}

int houji_cache_usb_ack_verified(struct houji_cache_usb_wire *wire, uint64_t offset, size_t length)
{
    if (!wire || !wire->transmit || !wire->ack_pending || offset != wire->last_offset || length != ChunkBytes ||
        !houji_cache_usb_within_deadline(wire)) {
        return -1;
    }
    wire->ack_pending = 0;
    uint8_t frame[FrameBytes] = {'H', 'C', 'A', '1'};
    put32(frame + 4, wire->last_id);
    put32(frame + 8, (uint32_t)offset);
    put32(frame + 12, (uint32_t)(offset >> 32));
    put32(frame + 16, ChunkBytes);
#ifdef A31_DUAL
    uint8_t extended[88+4*S_COUNT];
    a31_encode(wire,frame,extended);
    /* Append only on an already scheduled ACK. Serialized by the transfer owner. */
    static unsigned emitted,previous_phase,previous_time,previous_error;
    const unsigned phase=__atomic_load_n(&a32_words[S_PHASE],__ATOMIC_ACQUIRE);
    const unsigned at=__atomic_load_n(&a32_words[S_CLOCK],__ATOMIC_ACQUIRE);
    const unsigned err=__atomic_load_n(&a32_words[S_REGERR],__ATOMIC_ACQUIRE);
    static unsigned prev_md2,prev_files,prev_fault;
    const unsigned md2=__atomic_load_n(&a32_words[S_MD2],__ATOMIC_ACQUIRE);
    unsigned files=0;
    for (unsigned j=S_MAP0;j<=S_MAP2;j++)
        files+=(unsigned)__builtin_popcount(__atomic_load_n(&a32_words[j],__ATOMIC_ACQUIRE));
    const unsigned milestone=files==84?3u:(files>=42?2u:(files?1u:0u));
    const unsigned fault=!!(__atomic_load_n(&a32_words[S_DQ+Q_REJECT],__ATOMIC_ACQUIRE) |
                            __atomic_load_n(&a32_words[S_RQ+Q_REJECT],__ATOMIC_ACQUIRE) |
                            __atomic_load_n(&a32_words[S_MISMATCH],__ATOMIC_ACQUIRE));
    size_t used=88;
    if (emitted<24 && (prev_md2!=md2 || prev_files!=milestone || prev_fault!=fault || phase!=previous_phase || err!=previous_error ||
        (at>=previous_time && at-previous_time>=16000))) {
        extended[2]='Q';
        prev_md2=md2; prev_files=milestone; prev_fault=fault;
        for(unsigned i=0;i<S_COUNT;i++)
            put32(extended+88+i*4,__atomic_load_n(&a32_words[i],__ATOMIC_ACQUIRE));
        used=sizeof(extended);
        emitted++;
        previous_phase=phase;
        previous_time=at;
        previous_error=err;
    }
    if (transfer(wire, extended, used, 1).result != HOUJI_USB_TRANSFER_OK) {
#else
    if (transfer(wire, frame, sizeof(frame), 1).result != HOUJI_USB_TRANSFER_OK) {
#endif
        wire->failed = 1;
        return -1;
    }
    return 0;
}
