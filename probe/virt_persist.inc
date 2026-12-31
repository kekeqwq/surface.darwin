// Standalone process-to-process TCG control. Never included in the interactive guest.
#ifndef DENALI_EL0_STORE
#error "only for the synthetic store fixture"
#endif
#define NEW DATA "/private/denali-el0.new"
#define SAVED DATA "/private/denali-el0.saved"

static int hex16(const char *s)
{
    for (int i = 0; i < 16; i++) {
        if (!((s[i] >= 'a' && s[i] <= 'f') || (s[i] >= '0' && s[i] <= '9'))) return 0;
    }
    return 1;
}

#ifdef DENALI_EL0_CYCLE
static int cycle_done;
static int cycle_delete;
#ifdef DENALI_EL0_BARRIER
// Same saved-file descriptor and receipt boundaries in each standalone arm.
static unsigned barrier_mode;
static void post_rename(void)
{
    i64 fd = IO(5,SAVED,0x100,0);
    if (fd < 0 || barrier_mode > 3) stop(136,fd);
    REPORT(0x66,barrier_mode,fd,1,0);
    i64 status;
    switch (barrier_mode) {
    case 0: status = PID()-1; break;         // control: one getpid, no extra sync
    case 1: status = IO(95,fd,0,0); break;  // fsync on the renamed file
    case 2: status = IO(92,fd,51,0); break; // fcntl(F_FULLFSYNC)
    default: status = IO(36,0,0,0); break;  // sync, not an assertion of persistence
    }
    REPORT(0x67,barrier_mode,fd,status,0);
    check(137,CLOSE(fd),0);
    say("barrier returned; descriptor closed\n");
    for (;;) (void)pause_ms(500); // no unmount or normal power path in this test
}
#endif
#endif

static void persist(const char *token)
{
    static union { char page[4096]; pair first; } file;
    int create = token != 0;
    int mounted = volume(DATA,0);
    REPORT(0x60,create,mounted,PID(),0);
    if (!mounted) {
        if (create) stop(110,-1);
        check(111,IO(5,SAVED,0x100,0),-2);
        say("isolated: store absent\n");
#ifdef DENALI_EL0_CYCLE
        cycle_done = 2;
#endif
        return;
    }
    check(112,IO(5,NEW,0x100,0),-2);
#ifdef DENALI_EL0_CYCLE
    if (cycle_delete == 2) {
        check(131,IO(5,SAVED,0x100,0),-2);
        REPORT(0x64,2,2,PID(),0);
        say("both names absent on APFS\n");
        goto detach;
    }
#endif
    if (create) {
        if (!hex16(token) || token[16]) stop(113,-1);
        check(114,IO(5,SAVED,0x100,0),-2);
        for (unsigned i = 0; i < sizeof(file.page); i++) file.page[i] = token[i % 16];
        i64 fd = IO(5,NEW,0xb01,0600); // only a new, non-symlink regular file
        if (fd < 0) stop(115,fd);
        check(116,IO(4,fd,file.page,sizeof(file.page)),sizeof(file.page));
        check(117,IO(95,fd,0,0),0);
        check(118,CLOSE(fd),0);
        check(119,IO(128,NEW,SAVED,0),0);
        check(120,IO(5,NEW,0x100,0),-2);
#ifdef DENALI_EL0_BARRIER
        post_rename();
#else
        say("saved: 4096 bytes, fsync and rename OK\n");
#endif
    } else {
        i64 fd = IO(5,SAVED,0x100,0);
        if (fd < 0) stop(121,fd);
        char tag[17];
        check(122,IO(3,fd,file.page,sizeof(file.page)),sizeof(file.page));
        check(123,IO(3,fd,tag,1),0);
        check(124,CLOSE(fd),0);
        if (!hex16(file.page)) stop(125,-1);
        for (unsigned i = 0; i < sizeof(file.page); ++i) {
            if (file.page[i] != file.page[i % 16]) stop(126,i);
        }
        for (int i = 0; i < 16; i++) tag[i] = file.page[i];
        tag[16] = 0;
        say("restored: 4096 bytes, EOF, token="); say(tag); say("\n");
    }
    REPORT(0x61,create,file.first.lo,file.first.hi,sizeof(file.page));
#ifdef DENALI_EL0_CYCLE
    if (cycle_delete == 1) {
        check(132,IO(10,SAVED,0,0),0);
        check(133,IO(5,SAVED,0x100,0),-2);
        REPORT(0x63,0,2,PID(),0);
        say("unlinked: saved name absent\n");
    }
detach:
#endif
    // Full VFS checks, no forced unmount. The fixture controller is stopped
    // on the success path only. Require the underlying md0 view to reappear.
    check(127,IO(159,DATA,0,0),0);
    check(128,volume(DATA,0),0);
    REPORT(0x62,create,0,PID(),0);
    say("scratch unmounted; md0 visible\n");
#ifdef DENALI_EL0_CYCLE
    cycle_done = 1;
#endif
}
