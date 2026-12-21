#ifndef HOUJI_A32_STATUS_H
#define HOUJI_A32_STATUS_H
#include <stdint.h>
enum { S_PHASE, S_DEVICE, S_REGERR, S_HASH, S_DGRANT, S_RGRANT,
       S_DREAD, S_RREAD, S_WAIT, S_QFULL, S_TIMEOUT, S_BAD, S_VFS,
       S_PID1, S_MOUNT, S_CLOCK, S_COUNT };
#ifdef __cplusplus
extern "C" {
#endif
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
#endif
