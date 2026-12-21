#include "a31_pins.h"
static int a31_equal(const uint8_t *a,const uint8_t *b,size_t n)
{
    unsigned d=0;
    for(size_t i=0;i<n;i++) d|=a[i]^b[i];
    return !d;
}
/* Both ends contribute fresh random bytes. No in-band reset or downgrade. */
int a31_begin(struct houji_cache_usb_wire *w,const uint8_t nonce[16])
{
    uint8_t q[20]={'H','Y','R','3'}, s[36], zero[16]={0};
    if (w->active || w->failed || w->last_id || a31_equal(nonce,zero,16)) goto bad;
    for(unsigned i=0;i<16;i++) q[4+i]=nonce[i];
    if (transfer(w,q,20,1).result || transfer(w,s,36,0).result) goto bad;
    q[2]='S';
    if (!a31_equal(s,q,20) || a31_equal(s+20,zero,16)) goto bad;
    for(unsigned i=0;i<32;i++) w->session[i]=s[4+i];
    w->active=1;
    return 0;
bad:
    w->failed=1;
    return -1;
}
static void a31_encode(const struct houji_cache_usb_wire *w,const uint8_t f[24],uint8_t out[88])
{
    out[0]='H'; out[1]=w->role?'R':'D'; out[2]=f[2]; out[3]='3';
    for(unsigned i=0;i<32;i++) {
        out[4+i]=w->session[i];
        out[40+i]=a31Id[w->role][i];
    }
    put32(out+36,get32(f+4));
    for(unsigned i=8;i<24;i++) out[64+i]=f[i];
}
