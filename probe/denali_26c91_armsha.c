/* ARMv8 SHA-256 block compression for the Denali UEFI application only.
 * Called only after the EFI thread's SIMD access and the SHA2 feature are checked.
 * The scalar path and two known answers qualify this path on the Surface.
 */
#include <arm_neon.h>

void d91_armsha(uint32_t state[8],const uint8_t *p,unsigned blocks,const uint32_t *k) {
    uint32x4_t a=vld1q_u32(state),e=vld1q_u32(state+4);
    for (unsigned j=0;j<blocks;j++,p+=64) {
        uint32x4_t x=a,y=e,w[4];
        for (unsigned i=0;i<4;i++)
            w[i]=vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p+16*i)));
        for (unsigned i=0;i<16;i++) {
            unsigned m=i&3;
            uint32x4_t t=vaddq_u32(w[m],vld1q_u32(k+4*i));
            uint32x4_t before=x;
            x=vsha256hq_u32(x,y,t);
            y=vsha256h2q_u32(y,before,t);
            if (i<12) {
                uint32x4_t z=vsha256su0q_u32(w[m],w[(m+1)&3]);
                w[m]=vsha256su1q_u32(z,w[(m+2)&3],w[(m+3)&3]);
            }
        }
        a=vaddq_u32(a,x);
        e=vaddq_u32(e,y);
    }
    vst1q_u32(state,a);
    vst1q_u32(state+4,e);
}
