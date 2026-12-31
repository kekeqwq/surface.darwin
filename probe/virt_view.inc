// Static simulated lookup client, no dynamic linker. All the .dylib and cache
// pathnames below name 16-byte non-executable sentinels, never system files.
#if !defined(DENALI_EL0_VIEW) || defined(DENALI_EL0_STORE)
#error isolated diskless view test only
#endif
#define VIEW_PATHS(prefix) \
    prefix "/usr/lib/system/libsystem_kernel.dylib", \
    prefix "/usr/lib/system/libsystem_platform.dylib", \
    prefix "/usr/lib/system/libsystem_pthread.dylib", \
    prefix "/System/Library/dyld/dyld_shared_cache_arm64e", \
    prefix "/usr/lib/system/denali-lower", \
    prefix "/usr/lib/system/denali-absent"

static char view_file(unsigned i, const char *path)
{
    union { pair tag; char text[16]; } value;
    char extra;
    struct volume v;
    REPORT(0x70,i,PID(),0,0);
    i64 fd = IO(5,path,0x100,0); // O_RDONLY | O_NOFOLLOW
    if (fd == -2) {
        REPORT(0x71,i,2,0,0);
        return '-';
    }
    if (fd < 0) stop(141,fd);
    check(142,IO(3,fd,&value,16),16);
    check(143,IO(3,fd,&extra,1),0);
    check(144,CLOSE(fd),0);
    check(145,IO(345,path,&v,0),0);
    v.name[15] = 0;
    unsigned fs = equals(v.name,"hfs") ? 1 : equals(v.name,"apfs") ? 2 : 0;
#ifdef DENALI_EL0_BIND
    if (equals(v.name,"bindfs")) fs = 3;
#endif
    if (!fs || !(v.flags & 1)) stop(146,v.flags);
    char label = value.text[0];
    if (label != 'R' && label != 'D' && label != 'U') stop(147,label);
    receipt(0x71,i,0,value.tag.lo,value.tag.hi,v.fsid,fs,v.flags & 0x21);
    return label;
}

static void view_test(void)
{
#ifdef DENALI_EL0_BIND
#define PREBOOT "/System/Volumes/Preboot"
#define ALIAS "/System/Cryptexes/OS"
#define OWNER PREBOOT "/Cryptexes/OS"
#define GROUP(prefix) VIEW_PATHS(prefix), \
    prefix "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/Info.plist"
    static const char target[] = "../.." OWNER;
    char link[sizeof(target)] = {};
    REPORT(0x72,PID(),0,0,0);
    check(148,IO(58,ALIAS,link,sizeof(link)),sizeof(link)-1);
    if (!equals(link,target)) stop(149,-1);
    REPORT(0x73,PID(),sizeof(link)-1,0,0);
    const char *paths[] = {GROUP(""), GROUP(OWNER), GROUP(ALIAS),
                           PREBOOT "/denali-covered", PREBOOT "/denali-source"};
    _Static_assert(sizeof(paths)/sizeof(*paths)==23, "Preboot lookup count");
    char answer[27];
    for (unsigned i = 0; i < 23; i++)
        answer[i+i/7] = view_file(i,paths[i]);
    answer[7] = answer[15] = answer[23] = ' ';
    answer[26] = 0;
    say("root preboot alias outer: "); say(answer); say("\n");
#else
    const char *paths[] = {VIEW_PATHS(""), VIEW_PATHS("/view")};
    char answer[14];
    for (unsigned i = 0; i < 12; i++) answer[i+(i>=6)] = view_file(i,paths[i]);
    answer[6] = ' ';
    answer[13] = 0;
    say("/ + /view: "); say(answer); say("\n");
#endif
}
