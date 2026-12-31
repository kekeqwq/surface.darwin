/* Denali GOP scan lines 128..175 are distinct from the two early rows.
 * A normal IOKit mapping works when the current thread has a user map.
 * No firmware services, formatters, heap buffers or locks while drawing.
 * Keep the packet readout available even if this optional mapping fails.
 */
namespace d91panel {
static constexpr unsigned width=2880, rows=48, bytes=width*4*rows;
static constexpr uint64_t physical=0xe4800000ULL+128*11520;
static_assert(!(physical%4096) && !(bytes%4096) && width==80*36,"GOP geometry");
static OSSharedPtr<IOMemoryMap> view;
static uintptr_t surface;
static unsigned busy, failure, finished;

static void start() {
    OSSharedPtr<IOMemoryDescriptor> descriptor(IOMemoryDescriptor::withPhysicalAddress(
        physical,bytes,kIODirectionInOut),OSNoRetain);
    if (!descriptor) return;
    view=OSSharedPtr<IOMemoryMap>(descriptor->map(kIOMapAnywhere | kIOMapInhibitCache),OSNoRetain);
    if (!view || view->getLength()!=bytes) return;
    uintptr_t p=view->getVirtualAddress();
    if (!p || (p&4095)) return;
    for (unsigned i=0;i<bytes;i+=4096)
        if (!ssd09::writable(p+i,physical+i)) return;
    __atomic_store_n(&surface,p,__ATOMIC_RELEASE);
}

static const char *label(unsigned n) {
    switch(n) {
    case 204:return "NVME OK  GIC INIT";
    case 205:return "GIC DISTRIBUTOR";
    case 206:return "GIC REDISTRIBUTOR";
    case 207:return "CPU START";
    case 208:return "IRQ CONTROLLER";
    case 209:return "IRQ REGISTERED";
    case 210:return "CPU IRQ ENABLED";
    case 211:return "IRQ HANDLER";
    case 212:return "ENABLE GIC";
    case 213:return "ENABLE TIMER";
    case 214:return "CPU TIMER ARMED";
    case 215:return "CPU REGISTERED";
    case 216:return "CPU SERVICE";
    case 217:return "START BSD";
    case 218:return "BSD INIT";
    case 219:return "VFS INIT";
    case 220:return "STORAGE INIT";
    case 221:return "BLOCK STORAGE";
    case 222:return "LOAD APFS";
    case 223:return "REGISTER STORAGE";
    case 224:return "OPEN SYSTEM IMAGES";
    case 225:return "STORAGE STARTED";
    case 226:return "BSD AUTOCONFIG";
    case 227:return "FIND ROOT DEVICE";
    case 228:return "MOUNT ROOT";
    case 229:return "ROOT MOUNTED";
    case 230:return "SECURE ROOT";
    case 231:return "ROOT VNODE";
    case 232:return "ROOT POLICY RESULT";
    case 233:return "CREATE PID 1";
    case 234:return "PID 1 CREATED";
    case 235:return "PID 1 IPC";
    case 236:return "PID 1 RELEASED";
    case 237:return "BSD INIT COMPLETE";
    case 238:return "POST MOUNT";
    case 239:return "CREATE DATA DISK";
    case 240:return "INIT PROGRAM";
    case 241:return "MOUNT SYSTEMOS";
    case 242:return "SYSTEMOS RESULT";
    case 243:return "OPEN DATA";
    case 244:return "GIC DIST ERROR";
    case 245:return "GIC REDIST ERROR";
    case 246:return "CPU START ERROR";
    case 247:return "DATA STORE ERROR";
    case 248:return "NVME ERROR";
    case 249:return "ROOT MOUNT ERROR";
    case 250:return "DATA RESULT";
    case 251:return "DATA VFS RESULT";
    case 252:return "APP VIEW RESULT";
    case 253:return "EXEC PID 1";
    case 254:return "EXEC ERROR";
    case 255:return "EXEC RETURNED OK";
    default:return "BOOT";
    }
}

static unsigned glyph(char c,unsigned y) {
    static constexpr unsigned char font[][7]={
        {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,2,4,8,31},
        {30,1,1,14,1,1,30},{2,6,10,18,31,2,2},{31,16,16,30,1,1,30},
        {14,16,16,30,17,17,14},{31,1,2,4,8,8,8},{14,17,17,14,17,17,14},
        {14,17,17,15,1,1,14},
        {14,17,17,31,17,17,17},{30,17,17,30,17,17,30},{15,16,16,16,16,16,15},
        {30,17,17,17,17,17,30},{31,16,16,30,16,16,31},{31,16,16,30,16,16,16},
        {15,16,16,23,17,17,15},{17,17,17,31,17,17,17},{14,4,4,4,4,4,14},
        {7,2,2,2,2,18,12},{17,18,20,24,20,18,17},{16,16,16,16,16,16,31},
        {17,27,21,21,17,17,17},{17,25,25,21,19,19,17},{14,17,17,17,17,17,14},
        {30,17,17,30,16,16,16},{14,17,17,17,21,18,13},{30,17,17,30,20,18,17},
        {15,16,16,14,1,1,30},{31,4,4,4,4,4,4},{17,17,17,17,17,17,14},
        {17,17,17,17,17,10,4},{17,17,17,21,21,27,17},{17,17,10,4,10,17,17},
        {17,17,10,4,4,4,4},{31,1,2,4,8,16,31}
    };
    if (c>='0' && c<='9') return font[c-'0'][y];
    if (c>='A' && c<='Z') return font[10+c-'A'][y];
    return 0;
}

static inline void hex(char *p,unsigned v) {
    for (unsigned i=0;i<8;i++) p[7-i]="0123456789ABCDEF"[(v>>(4*i))&15];
}
static void draw(unsigned n,unsigned info,unsigned io) {
    const uintptr_t base=__atomic_load_n(&surface,__ATOMIC_ACQUIRE);
    if (!base || __atomic_load_n(&finished,__ATOMIC_RELAXED) ||
        __atomic_exchange_n(&busy,1U,__ATOMIC_ACQUIRE)) return;
    if (!failure) {
        const bool stop=n>=244 && n<=249;
        const bool bad=stop || n==254 || (info && (n==242 || (n>=250 && n<=252)));
        char text[80]={};
        text[1]='S'; text[2]='2'; text[3]=char('0'+(n/10)%10); text[4]=char('0'+n%10);
        const char *name=label(n);
        for (unsigned i=0;i<23 && name[i];i++) text[7+i]=name[i];
        memcpy(text+32,"IO",2); hex(text+35,io);
        memcpy(text+47,"IRQ",3); hex(text+51,unsigned(armcpu_timer_interrupts));
        memcpy(text+63,"INFO",4); hex(text+68,info);
        for (unsigned y=0;y<rows;y++) {
            volatile uint32_t *p=reinterpret_cast<volatile uint32_t *>(base)+y*width;
            for (unsigned j=0;j<80;j++) {
                unsigned bits=(y>=3 && y<45) ? glyph(text[j],(y-3)/6) : 0;
                uint32_t ink=j>=32 ? 0xffb5ddff : bad ? 0xffffa377 : 0xff72f5c1;
                for (unsigned x=0;x<6;x++) {
                    uint32_t color=x<5 && (bits&(16U>>x)) ? ink : 0xff0c1929;
                    for (unsigned k=0;k<6;k++) *p++=color;
                }
            }
        }
        ssd09::barrier();
        if (stop) failure=n;
        if (n==255) __atomic_store_n(&finished,1U,__ATOMIC_RELAXED);
    }
    __atomic_store_n(&busy,0U,__ATOMIC_RELEASE);
}
} // namespace d91panel
