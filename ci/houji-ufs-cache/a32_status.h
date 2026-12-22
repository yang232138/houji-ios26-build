#ifndef HOUJI_A32_STATUS_H
#define HOUJI_A32_STATUS_H
#include <stdint.h>
enum { Q_REQ,Q_PEAK,Q_WAIT,Q_US,Q_PRESSURE,Q_REJECT,Q_TIMEOUT,Q_DONE,Q_FAILED,
       Q_ENQ,Q_DEQ,Q_GRANT,Q_FULL,Q_DEPTH,Q_BYTES,Q_ERRNO,Q_FIRST_READ,Q_COUNT };
enum { S_PHASE, S_DEVICE, S_REGERR, S_HASH, S_DGRANT, S_RGRANT,
       S_DREAD, S_RREAD, S_WAIT, S_QFULL, S_TIMEOUT, S_BAD, S_VFS,
       S_PID1, S_MOUNT, S_CLOCK, S_MD2, S_MAP0,S_MAP1,S_MAP2,S_MISMATCH,
       S_DQ, S_RQ=S_DQ+Q_COUNT, S_COUNT=S_RQ+Q_COUNT };
#ifdef __cplusplus
extern "C" {
#endif
int a41_sleepable(void);
void a32_sample_start(void);
void a32_random(uint8_t *);
extern uint32_t a32_words[S_COUNT];
#ifdef __cplusplus
}
#endif
static inline void a32_set(unsigned k,uint32_t v) {
    __atomic_store_n(a32_words+k,v,__ATOMIC_RELEASE);
}
static inline void a32_inc(unsigned k) {
    __atomic_fetch_add(a32_words+k,1U,__ATOMIC_RELAXED);
}
/* Serialized by gUsbCacheIOLock. Saturate instead of wrapping. */
static inline void a41_add_us(unsigned k,uint64_t ns) {
    uint32_t old=__atomic_load_n(a32_words+k,__ATOMIC_RELAXED);
    uint64_t total=old+ns/1000;
    a32_set(k,total>UINT32_MAX?UINT32_MAX:(uint32_t)total);
}
static inline void a41_add32(unsigned k,uint32_t value) {
    uint32_t old=__atomic_load_n(a32_words+k,__ATOMIC_RELAXED);
    uint64_t total=(uint64_t)old+value;
    a32_set(k,total>UINT32_MAX?UINT32_MAX:(uint32_t)total);
}
#endif
