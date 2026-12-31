/* FIPS 180-4 SHA-256, one message at a time. This code never receives signing keys. */
#include <stdint.h>
static int use_armsha;
void d91_armsha(uint32_t *,const uint8_t *,unsigned,const uint32_t *);

static const uint32_t d91_k[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

static uint32_t d91_r(uint32_t a,unsigned n) {return (a>>n)|(a<<(32-n));}

static void d91_blocks(uint32_t *s,const uint8_t *p,unsigned count) {
    if (use_armsha) {d91_armsha(s,p,count,d91_k);return;}
    for (unsigned z=0;z<count;z++,p+=64) {
        uint32_t w[64],a=s[0],b=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
        for (unsigned i=0;i<16;i++) {
            const uint8_t *b0=p+i*4;
            w[i]=((uint32_t)b0[0]<<24)|(b0[1]<<16)|(b0[2]<<8)|b0[3];
        }
        for (unsigned i=16;i<64;i++) {
            uint32_t x=w[i-15],y=w[i-2];
            w[i]=w[i-16]+w[i-7]+(d91_r(x,7)^d91_r(x,18)^(x>>3))+
                 (d91_r(y,17)^d91_r(y,19)^(y>>10));
        }
        for (unsigned i=0;i<64;i++) {
            uint32_t m=h+(d91_r(e,6)^d91_r(e,11)^d91_r(e,25))+((e&f)^(~e&g))+d91_k[i]+w[i];
            uint32_t n=(d91_r(a,2)^d91_r(a,13)^d91_r(a,22))+((a&b)^(a&c)^(b&c));
            h=g;g=f;f=e;e=d+m;d=c;c=b;b=a;a=m+n;
        }
        s[0]+=a;s[1]+=b;s[2]+=c;s[3]+=d;s[4]+=e;s[5]+=f;s[6]+=g;s[7]+=h;
    }
}

static void d91_hash(const uint8_t *p,unsigned bytes,uint8_t result[32]) {
    uint32_t s[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint8_t last[128];
    const unsigned n=bytes&63U,pad=n>=56?128:64;
    uint64_t bits=(uint64_t)bytes*8;
    d91_blocks(s,p,bytes>>6);
    p+=bytes-n;
    for (unsigned i=0;i<pad;i++) last[i]=i<n?p[i]:i==n?0x80:0;
    for (unsigned i=0;i<8;i++) last[pad-1-i]=(uint8_t)(bits>>(8*i));
    d91_blocks(s,last,pad>>6);
    for (unsigned i=0;i<32;i++) result[i]=(uint8_t)(s[i>>2]>>(8*(3-(i&3))));
}

static int hash_ok(const uint8_t *p,unsigned bytes,const uint8_t *expected) {
    uint8_t result[32];
    d91_hash(p,bytes,result);
    return same(result,expected,32);
}

static int sha_examples(void) {
    static const uint8_t a[]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    static const uint8_t b[]={0x12,0x11,0xb6,0x88,0x58,0x90,0xbe,0x48,0xf8,0x99,0x34,0xec,0x52,0x46,0xf1,0xce,0x3c,0xff,0xf4,0x6c,0x62,0x6c,0xfc,0xd6,0x86,0xd5,0xfd,0xce,0x9b,0x1f,0xb8,0x30};
    uint8_t data[253];
    for (unsigned i=0;i<253;i++) data[i]=(uint8_t)i;
    return hash_ok((const uint8_t *)"abc",3,a) && hash_ok(data,253,b);
}

static int qualify_sha(void) {
    UINT64 id,access;
    use_armsha=0;
    if (!sha_examples()) return 0;
    __asm__ volatile("mrs %0, ID_AA64ISAR0_EL1":"=r"(id));
    __asm__ volatile("mrs %0, CPACR_EL1":"=r"(access));
    if (((id>>12)&15)>=1 && ((id>>12)&15)<=2 && (access&(1ULL<<20))) {
        use_armsha=1;
        if (!sha_examples()) return 0;
    }
    return 1;
}
