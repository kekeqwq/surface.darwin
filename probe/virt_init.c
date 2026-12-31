// Private QEMU virt ramdisk only. Static ARM64 Darwin development programs.
// These are not Apple's launchd, dyld, or an installer. No disk/network API.
typedef unsigned long word;
typedef long i64;
typedef unsigned int u32;
typedef struct { i64 lo, hi; } pair;
extern pair bsd(i64 number, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f);
extern void receipt(word stage, word a, word b, word c, word d, word e, word f, word g);
#define CALL(n,a,b,c,d,e,f) bsd(n,(i64)(a),(i64)(b),(i64)(c),(i64)(d),(i64)(e),(i64)(f))
#define IO(n,a,b,c) CALL(n,a,b,c,0,0,0).lo
#define PID() IO(20,0,0,0)
#define PPID() IO(39,0,0,0)
#define CLOSE(fd) IO(6,fd,0,0)
#define REPORT(n,a,b,c,d) receipt(n,a,b,c,d,0,0,0)
#define CHANNEL 7

static i64 pause_ms(unsigned ms)
{
    const i64 tv[] = {0, ms * 1000};
    return CALL(93,0,0,0,0,tv,0).lo; // select with timeout and no descriptors
}

static __attribute__((noreturn)) void stop(word at, i64 value)
{
    REPORT(0xff,at,value,PID(),PPID());
    if (PID() != 1) (void)IO(1,109,0,0);
    for (;;) (void)pause_ms(500);
}

static void check(word stage, i64 actual, i64 expected)
{
    if (actual != expected) stop(stage,actual);
}

static pair read_boot_id(void)
{
    pair id;
    char extra;
    i64 fd = IO(5,"/boot.id",0,0);
    if (fd < 0) stop(10,fd);
    check(11,IO(3,fd,&id,sizeof(id)),sizeof(id));
    check(12,IO(3,fd,&extra,1),0);
    check(13,CLOSE(fd),0);
    return id;
}

#ifdef DENALI_JOB
void run(void)
{
    i64 pid = PID(), ppid = PPID();
    if (pid <= 1 || ppid != 1) stop(20,pid);
    pair id = read_boot_id();
    REPORT(0x20,pid,ppid,id.lo,id.hi);
    check(21,IO(4,CHANNEL,&id,sizeof(id)),sizeof(id));
    check(22,CLOSE(CHANNEL),0);
    (void)IO(1,23,0,0);
    stop(23,-1);
}
#else
static i64 out = -1;
static i64 say(const char *s)
{
    word n = 0;
    while (s[n]) ++n;
    return out < 0 ? out : IO(4,out,s,n);
}

static word info(int group, int key, void *buf, word size)
{
    const int mib[] = {group, key};
    word len = size;
    check(30,CALL(202,mib,2,buf,&len,0,0).lo,0);
    if (!len || len > size) stop(31,len);
    return len;
}

static void service(pair id)
{
    pair pipe = CALL(42,0,0,0,0,0,0);
    if (pipe.lo < 0 || pipe.hi < 0 || pipe.lo == pipe.hi ||
        pipe.lo == CHANNEL || pipe.hi == CHANNEL) stop(40,pipe.lo);
    pair child = CALL(2,0,0,0,0,0,0);
    if (child.lo < 0) stop(41,child.lo);
    if (child.hi) {
        const char *args[] = {"/bin/denali-job", 0};
        check(42,CLOSE(pipe.lo),0);
        check(43,IO(90,pipe.hi,CHANNEL,0),CHANNEL);
        check(44,CLOSE(pipe.hi),0);
        stop(45,IO(59,args[0],args,&args[1]));
    }
    if (child.lo <= 1) stop(46,child.lo);
    check(47,CLOSE(pipe.hi),0);
    pair got;
    i64 bytes = IO(3,pipe.lo,&got,sizeof(got));
    check(48,CLOSE(pipe.lo),0);
    int status = -1;
    check(49,CALL(7,child.lo,&status,0,0,0,0).lo,child.lo);
    REPORT(0x30,child.lo,status,bytes,PID());
    check(50,status,23<<8);
    if (bytes != sizeof(got) || got.lo != id.lo || got.hi != id.hi) stop(51,bytes);
    REPORT(0x31,got.lo,got.hi,child.lo,PID());
}

static void number(word value)
{
    char digits[21];
    unsigned i = sizeof(digits)-1;
    digits[i] = 0;
    do {
        digits[--i] = '0' + value % 10;
        value /= 10;
    } while (value);
    say(digits+i);
}

static int equals(const char *s, const char *key)
{
    while (*s && *s == *key) { ++s; ++key; }
    return *s == *key;
}

static void list_root(void)
{
    // Darwin getdirentries64: ino64, seekoff, reclen, namlen, type, name.
    i64 fd = IO(5,"/",0,0), cursor = 0;
    if (fd < 0) stop(70,fd);
    unsigned char buf[2048];
    i64 len = CALL(344,fd,buf,sizeof(buf),&cursor,0,0).lo;
    check(71,CLOSE(fd),0);
    if (len <= 0 || len > (i64)sizeof(buf)) stop(72,len);
    for (i64 i = 0; i < len; ) {
        if (len-i < 22) stop(73,i);
        unsigned n = buf[i+16] | (buf[i+17] << 8);
        unsigned count = buf[i+18] | (buf[i+19] << 8);
        if (n > len-i || 22 + count > n || buf[i+21+count]) stop(74,n);
        int printable = count && buf[i+21] != '.';
        for (unsigned j = 0; j < count; ++j) {
            unsigned char ch = buf[i+21+j];
            if (ch < 32 || ch > 126) printable = 0;
        }
        if (printable) {
            say((const char *)buf+i+21); say("  ");
        }
        i += n;
    }
    say("\n");
}

// Darwin statfs64, bsd/sys/mount.h. Only inspect the two fixture mount points.
struct volume {
    u32 bsize, iosize;
    word blocks, free, avail, files, ffree, fsid;
    u32 owner, type, flags, subtype;
    char name[16], at[1024], from[1024];
    u32 ext, reserved[7];
};
_Static_assert(sizeof(struct volume) == 2168, "statfs64 ABI");

#define DATA "/System/Volumes/Data"
#ifdef DENALI_EL0_VIEW
#include "virt_view.inc"
#else
static int volume(const char *path, int show)
{
    struct volume v;
    check(80,IO(345,path,&v,0),0);
    v.name[15] = v.at[1023] = v.from[1023] = 0;
    if (show) {
        say(path); say("  "); say(v.name); say("  "); say(v.from);
        say(v.flags & 1 ? "  ro\n" : "  rw\n");
    }
    if (equals(v.name,"hfs") && equals(v.at,"/") && (v.flags & 1)) return 0;
#ifdef DENALI_EL0_RECOVER
    if (equals(v.name,"apfs") && equals(v.at,DATA) && (v.flags & 1)) return 1;
#else
    if (equals(v.name,"apfs") && equals(v.at,DATA) && !(v.flags & 1)) return 1;
#endif
    stop(81,v.flags);
}

static void ram_test(void)
{
    // A write request must fail on the read-only HFS+ md0; never remount it.
    check(82,volume("/",0),0);
    check(83,IO(5,"/mnt/denali.tmp",0xb01,0600),-30);
    REPORT(0x50,30,0,0,0);
    say("md0 is read-only\n");
}

#ifdef DENALI_EL0_RECOVER
#include "virt_recover.inc"
#elif defined(DENALI_EL0_STORE)
#include "virt_persist.inc"
#else
static void data_test(pair id)
{
    // /private is a firmlink only in the matching UUID arm. Require the
    // expected filesystem and the marker from the earlier kernel mount.
    int mounted = volume(DATA,0);
    check(84,volume("/private",0),mounted);
    i64 fd = IO(5,"/private/denali-fixture",0x100,0);
    if (!mounted) {
        check(85,fd,-2);
        REPORT(0x51,0,0,0,0);
        say("no APFS Data; no write attempted\n");
        return;
    }
    if (fd < 0) stop(86,fd);
    char text[17];
    check(87,IO(3,fd,text,sizeof(text)),16);
    check(88,CLOSE(fd),0);
    text[16] = 0;
    if (!equals(text,"Denali-Memory-2\n")) stop(89,-1);
    REPORT(0x51,1,id.lo,id.hi,0);
    const char *path = "/private/denali.tmp";
    const char *alias = DATA "/private/denali.tmp";
    fd = IO(5,path,0xb01,0600); // O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY
    if (fd < 0) stop(90,fd);
    check(91,IO(4,fd,&id,sizeof(id)),sizeof(id));
    check(92,IO(95,fd,0,0),0); // fsync
    check(93,CLOSE(fd),0);
    fd = IO(5,alias,0x100,0);
    if (fd < 0) stop(94,fd);
    pair copy;
    check(95,IO(3,fd,&copy,sizeof(copy)),sizeof(copy));
    check(96,IO(3,fd,text,1),0);
    check(97,CLOSE(fd),0);
    if (copy.lo != id.lo || copy.hi != id.hi) stop(98,-1);
    check(99,IO(10,alias,0,0),0);
    check(100,IO(5,path,0x100,0),-2);
    REPORT(0x52,1,copy.lo,copy.hi,sizeof(copy));
    say("APFS: created, fsynced, read back 16 bytes via Data, unlinked (volatile)\n");
}
#endif
#endif // !DENALI_EL0_VIEW

static void dispatch(char *line, pair id, word beat)
{
    // Fixed builtins only. Never execute a user-supplied path or use a host filesystem.
    if (equals(line,"help")) {
#if defined(DENALI_EL0_VIEW)
        say("automated read-only lookup fixture only\n");
#elif defined(DENALI_EL0_STORE)
        say("automated storage fixture only\n");
#else
        say("help  uname  id  ls  df  ticks  job  ram  data  echo TEXT\n");
#endif
    } else if (equals(line,"uname")) {
        char version[512];
        word n = info(1,4,version,sizeof(version));
        if (version[n-1]) stop(75,n);
        say(version); say("\n");
    } else if (equals(line,"id")) {
        say("pid="); number(PID()); say(" ppid="); number(PPID());
        say(" uid="); number(IO(24,0,0,0)); say(" gid="); number(IO(47,0,0,0)); say("\n");
    } else if (equals(line,"ls")) {
        list_root();
#ifdef DENALI_EL0_VIEW
    } else if (equals(line,"view")) {
        view_test();
#else
    } else if (equals(line,"ram")) {
        ram_test();
    } else if (equals(line,"df")) {
        check(101,volume("/",1),0);
        (void)volume(DATA,1);
#ifdef DENALI_EL0_RECOVER
    } else if (equals(line,"get")) {
        recover_file();
#elif defined(DENALI_EL0_STORE)
#ifdef DENALI_EL0_BARRIER
    } else if (line[0] == 'b' && line[1] == 'r' && line[2] >= '0' && line[2] <= '3' && line[3] == ' ') {
        barrier_mode = (unsigned)(line[2] - '0');
#else
    } else if (line[0] == 'p' && line[1] == 'u' && line[2] == 't' && line[3] == ' ') {
#endif
        persist(line+4);
    } else if (equals(line,"get")) {
        persist(0);
#ifdef DENALI_EL0_CYCLE
    } else if (equals(line,"drop") || equals(line,"empty")) {
        cycle_delete = equals(line,"drop") ? 1 : 2;
        persist(0);
    } else if (cycle_done && (equals(line,"off") || (cycle_done == 1 && equals(line,"restart")))) {
        word how = equals(line,"off") ? 8 : 0; // RB_HALT or RB_AUTOBOOT, never quick or nosync
        check(134,volume(DATA,0),0);
        say(how ? "power: normal halt\n" : "power: normal restart\n");
        REPORT(0x65,how,PID(),0,0);
        stop(135,IO(55,how,0,0));
#endif
#else
    } else if (equals(line,"data")) {
        data_test(id);
#endif
#endif // !DENALI_EL0_VIEW
    } else if (equals(line,"job")) {
        service(id);
        say("child exited 23; boot ID verified\n");
    } else if (equals(line,"ticks")) {
        say("completed sleeps: "); number(beat); say("\n");
    } else if (line[0] == 'e' && line[1] == 'c' && line[2] == 'h' && line[3] == 'o' && line[4] == ' ') {
        say(line+5); say("\n");
    } else if (line[0]) {
        say("unknown command; type help\n");
    }
    say("denali> ");
}

static void console(pair id, word beat)
{
    static char line[96];
    static unsigned used;
    static int discard;
    char buf[128];
    i64 n = IO(3,out,buf,sizeof(buf));
    if (n == -35 || n == -4) return; // EAGAIN, EINTR
    if (n < 0) stop(76,n);
    for (i64 i = 0; i < n; ++i) {
        char ch = buf[i];
        if (ch == '\n' || ch == '\r') {
            line[used] = 0;
            if (!discard) dispatch(line,id,beat);
            else say("invalid input\ndenali> ");
            used = 0;
            discard = 0;
        } else if (ch >= ' ' && ch <= '~' && used < sizeof(line)-1) {
            line[used++] = ch;
        } else {
            discard = 1;
        }
    }
}

void run(void)
{
    i64 pid = PID(), ppid = PPID();
    REPORT(1,pid,ppid,0,0);
    if (pid != 1 || ppid) stop(1,pid);
    out = IO(5,"/dev/console",6,0); // O_RDWR | O_NONBLOCK
    i64 written = say("\nDenali / Darwin   |   TCG guest, volatile RAM root\n");
    REPORT(2,out,written,0,0);
    union { char s[32]; word w[4]; } os = {{0}}, release = {{0}};
    u32 pagesize = 0, ncpu = 0;
    word memory = 0;
    check(3,info(1,1,os.s,sizeof(os.s)),7);
    word n = info(1,2,release.s,sizeof(release.s));
    if (os.w[0] != 0x6e6977726144UL || release.s[n-1]) stop(4,os.w[0]);
    check(5,info(6,7,&pagesize,sizeof(pagesize)),sizeof(pagesize));
    check(6,info(6,3,&ncpu,sizeof(ncpu)),sizeof(ncpu));
    check(7,info(6,24,&memory,sizeof(memory)),sizeof(memory));
    receipt(3,os.w[0],release.w[0],release.w[1],pagesize,ncpu,memory,pid);
    say(os.s); say(" "); say(release.s); say("  arm64   PID 1 running\n");
    pair id = read_boot_id();
    REPORT(4,pid,id.lo,id.hi,0);
    service(id);
    say("service: fork + exec + pipe + wait4 OK\n");
    say("CPUs: "); number(ncpu); say("   page bytes: "); number(pagesize);
    say("   memory MiB: "); number(memory >> 20);
    say("\nsupervisor ready; type help. Not macOS launchd.\ndenali> ");
    for (word beat = 1; ; ++beat) {
        check(60,pause_ms(100),0);
        check(61,PID(),1);
        REPORT(0x40,beat,PID(),id.lo,id.hi);
        if (out >= 0) console(id,beat);
    }
}
#endif
