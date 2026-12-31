/* Separate PID 1 for a single fresh TCG store only. */
#if !defined(DENALI_EL0_STORE) || defined(DENALI_EL0_CYCLE) || defined(DENALI_JOB)
#error "no recovery, power or job interface"
#endif
#include "virt_feedback.h"
static unsigned feedback_result;

static unsigned read_feedback(unsigned step)
{
    static const char key[] = "kern.denali_store_receipt";
    u32 value = ~0U;
    word bytes = sizeof(value);
    i64 error = CALL(274,key,sizeof(key)-1,&value,&bytes,0,0).lo;
    REPORT(0x68,step,value,bytes,error);
    if (error || bytes != sizeof(value) || (step == 0 ? value != FB_PENDING :
        (value != FB_CHECKED && value != FB_FAILED))) stop(138,error);
    return value;
}

static void finish_feedback(void)
{
    feedback_result = read_feedback(1);
    REPORT(0x69,feedback_result == FB_CHECKED,feedback_result,0,0);
    if (feedback_result == FB_CHECKED)
        say("store: readback verified; controller stopped\n");
    else
        say("store: I/O failure; persistence NOT confirmed\n");
}

static void repeat_feedback(void)
{
    if (!feedback_result || read_feedback(2) != feedback_result) stop(139,feedback_result);
}
