/* Fixed single-use PID 1 experiment. A successful recheck permits only the
 * existing normal syscall request; it cannot open a fence or publish a ticket. */
#if !defined(DENALI_TCG_PREFLIGHT) || !defined(DENALI_TCG_FEEDBACK) || !defined(DENALI_EL0_STORE) || \
    defined(DENALI_EL0_CYCLE) || defined(DENALI_JOB)
#error "only for the separate single-transaction TCG supervisor"
#endif
static unsigned restart_attempted;

static void restart_preflight(void)
{
    static const char key[] = "kern.denali_store_receipt";
    const unsigned previous = feedback_result;
    const unsigned repeated = restart_attempted;
    restart_attempted = 1;
    u32 current = ~0U;
    word bytes = sizeof(current);
    i64 error = CALL(274,key,sizeof(key)-1,&current,&bytes,0,0).lo;
    REPORT(0x6a,previous,current,bytes,error);
    const i64 pid = PID();
    const int mounted = volume(DATA,0);
    const unsigned allow = !repeated && pid == 1 && !mounted && !error && bytes == sizeof(current) &&
        previous == FB_CHECKED && current == FB_CHECKED;
    REPORT(0x6b,allow,mounted,pid,repeated);
    if (!allow) {
        say("restart refused: storage preflight failed; console remains active\n");
        return;
    }
    say("power: normal restart\n");
    REPORT(0x65,0,pid,0,0);
    stop(135,IO(55,0,0,0));
}
