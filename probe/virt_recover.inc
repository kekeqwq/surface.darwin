// Read-only inspection of the fixed interrupted TCGData fixtures. No create or reset command.
#if !defined(DENALI_EL0_STORE) || defined(DENALI_EL0_CYCLE)
#error "only for the private read-only store reader"
#endif
static void recover_file(void)
{
    static union { char page[4096]; pair first; } file;
    check(140,volume(DATA,0),1);
    REPORT(0x60,0,1,PID(),0);
    check(141,IO(5,DATA "/private/denali-el0.new",0x100,0),-2);
    i64 fd = IO(5,DATA "/private/denali-el0.saved",0x100,0);
    if (fd == -2) {
        REPORT(0x64,2,2,PID(),0);
        say("read-only: neither name exists\n");
    } else {
        check(142,fd,1);
        char extra;
        check(143,IO(3,fd,file.page,sizeof(file.page)),sizeof(file.page));
        check(144,IO(3,fd,&extra,1),0);
        check(145,CLOSE(fd),0);
        for (unsigned i = 16; i < sizeof(file.page); ++i)
            if (file.page[i] != file.page[i % 16]) stop(146,i);
        REPORT(0x61,0,file.first.lo,file.first.hi,sizeof(file.page));
        say("read-only: saved 4096 bytes and EOF\n");
    }
    check(147,IO(159,DATA,0,0),0);
    check(148,volume(DATA,0),0);
    REPORT(0x62,0,0,PID(),0);
    say("scratch unmounted; md0 visible\n");
}
