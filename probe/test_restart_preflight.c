/* Test only the exact PID 1 decision. No host syscalls, devices or guest launch. */
#include <assert.h>
#include <string.h>
#define DENALI_TCG_PREFLIGHT 1
#define DENALI_TCG_FEEDBACK 1
#define DENALI_EL0_STORE 1
#include "virt_feedback.h"
#define DATA "/System/Volumes/Data"
typedef long i64;
typedef unsigned long word;
typedef unsigned u32;
typedef struct { i64 lo; } result;
static unsigned feedback_result, value, traces, queried, restart, stop_count, refused, normal;
static i64 error, mock_pid;
static word width;
static int active;
static word seen[3][5];
static result read_status(unsigned n, const char *name, word len, u32 *out, word *bytes, int newp, int newlen)
{
    assert(n == 274 && len == strlen(name) && !strcmp(name,"kern.denali_store_receipt"));
    assert(!newp && !newlen && *bytes == 4 && *out == ~0U);
    ++queried;
    *out = value;
    *bytes = width;
    return (result){error};
}
static int volume(const char *path, int show)
{
    assert(!strcmp(path,DATA) && !show && queried == 1 && traces == 1);
    return active;
}
static void report(word event, word a, word b, word c, word d)
{
    assert(traces < 3);
    word row[] = {event,a,b,c,d};
    memcpy(seen[traces++],row,sizeof(row));
}
static void say(const char *s)
{
    if (!strcmp(s,"power: normal restart\n")) ++normal;
    else {
        assert(!strcmp(s,"restart refused: storage preflight failed; console remains active\n"));
        ++refused;
    }
}
static i64 request(int n, int how, int a, int b)
{
    assert(n == 55 && !how && !a && !b && traces == 3 && !refused && normal == 1);
    ++restart;
    return -1;
}
static void stop(unsigned stage, i64 status)
{
    assert(stage == 135 && status == -1 && restart == 1);
    ++stop_count;
}
#define CALL(n,a,b,c,d,e,f) read_status(n,a,b,c,d,e,f)
#define IO(n,a,b,c) request(n,a,b,c)
#define REPORT(n,a,b,c,d) report(n,a,b,c,d)
#define PID() mock_pid
#include "virt_restart_preflight.inc"

static void exercise(unsigned previous, unsigned reply, int err, word n, int mounted, i64 process, unsigned repeat)
{
    feedback_result = previous;
    value = reply;
    error = err;
    width = n;
    active = mounted;
    mock_pid = process;
    traces = queried = restart = stop_count = refused = normal = 0;
    assert(restart_attempted == repeat);
    const unsigned allowed = previous == 2 && reply == 2 && !err && n == 4 && !mounted && process == 1 && !repeat;
    restart_preflight();
    assert(restart_attempted == 1 && queried == 1 && feedback_result == previous);
    assert(restart == allowed && normal == allowed && stop_count == allowed && refused == !allowed);
    assert(traces == 2 + allowed);
    const word expect[][5] = {{0x6a,previous,reply,n,(word)err},{0x6b,allowed,(word)mounted,(word)process,repeat},
                              {0x65,0,(word)process,0,0}};
    assert(!memcmp(seen,expect,sizeof(seen[0])*traces));
}

int main(void)
{
    const unsigned values[] = {0,1,2,3,4,5,6,~0U};
    const word lengths[] = {0,3,4,5,8,~0UL};
    for (unsigned i = 0; i < 8; ++i) for (unsigned j = 0; j < 8; ++j)
    for (unsigned n = 0; n < 6; ++n) for (int error_index = 0; error_index < 2; ++error_index)
    for (int m = 0; m < 2; ++m) for (int p = 0; p < 3; ++p) {
        restart_attempted = 0;
        exercise(values[i],values[j],error_index ? -5 : 0,lengths[n],m,p,0);
        // A repeated request cannot escalate after any outcome, even with a later clean reading.
        exercise(2,2,0,4,0,1,1);
    }
}
