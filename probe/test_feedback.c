/* Native C control for the exact TCG observer, sysctl handler and PID 1 consumer.
 * No disk, syscall, VM, or kernel API is used by this unit test. */
#include <assert.h>
#include <errno.h>
#include <setjmp.h>
#include <stddef.h>
#include <string.h>

#define DEVELOPMENT 1
#define DENALI_TCG_COMMIT 1
#define DENALI_TCG_CYCLE 1
#define DENALI_EL0_STORE 1
#define CTLTYPE_INT 1
#define CTLFLAG_RD 2
#define CTLFLAG_LOCKED 4
#define SYSCTL_PROC(parent, id, name, flags, ptr, arg, handler, fmt, desc) \
    _Static_assert((flags) == 7, "read-only integer")
struct request { int p; unsigned newptr, newlen; unsigned *oldptr; size_t oldlen; };
static const int initproc = 1;
static int copy_error;
#define SYSCTL_HANDLER_ARGS (struct request *req)
static int copy_out(struct request *req, const unsigned *value, size_t n)
{
    assert(n == 4 && n == req->oldlen && req->oldptr);
    if (!copy_error) *req->oldptr = *value;
    return copy_error;
}
#define SYSCTL_OUT(r, p, n) copy_out(r,p,n)
#include "virt_feedback.inc"

typedef long i64;
typedef unsigned long word;
typedef unsigned u32;
typedef struct { i64 lo; } result;
static int tamper, confirmed, refused, receipts;
static jmp_buf park;
static void stop(unsigned at, i64 ignored)
{
    (void)ignored;
    assert(at == 138 || at == 139);
    longjmp(park, 1);
}
static result query(unsigned n, const char *s, size_t size, unsigned *v, word *bytes, int newptr, int newlen)
{
    assert(n == 274 && size == strlen(s) && !strcmp(s,"kern.denali_store_receipt"));
    assert(*bytes == 4 && *v == ~0U && !newptr && !newlen);
    struct request r = {1,0,0,v,*bytes};
    int error = sysctl_denali_store_receipt(&r);
    if (tamper) *bytes = 3;
    return (result){-error};
}
#define CALL(n,a,b,c,d,e,f) query(n,a,b,c,d,e,f)
#define REPORT(n,a,b,c,d) do { assert((n)==0x68 || (n)==0x69); ++receipts; } while (0)
static void say(const char *s)
{
    if (!strcmp(s, "store: readback verified; controller stopped\n")) ++confirmed;
    else { assert(!strcmp(s, "store: I/O failure; persistence NOT confirmed\n")); ++refused; }
}
#include "virt_feedback_user.inc"

static void bad_read(unsigned step)
{
    const int was = confirmed + refused;
    if (setjmp(park) == 0) {
        if (step == 0) (void)read_feedback(0);
        else if (step == 1) finish_feedback();
        else repeat_feedback();
        assert(0 && "accepted missing, corrupt, premature or changing status");
    }
    assert(was == confirmed + refused);
}

int main(void)
{
    unsigned sink = ~0U;
    struct request deny[] = {{0,0,0,&sink,4},{2,0,0,&sink,4},{1,1,0,&sink,4},{1,0,1,&sink,4},
                             {1,0,0,NULL,4},{1,0,0,&sink,3},{1,0,0,&sink,5}};
    for (unsigned i = 0; i < sizeof(deny)/sizeof(*deny); ++i) {
        assert(sysctl_denali_store_receipt(&deny[i]) == (i < 4 ? EPERM : EINVAL));
        assert(sink == ~0U && denali_feedback_state == FB_UNKNOWN);
    }
    bad_read(0);
    bad_read(1);
    bad_read(2);
    for (unsigned fault = 0; fault <= 1; ++fault) {
        denali_feedback_state = FB_UNKNOWN;
        feedback_result = 0;
        denali_feedback_observe(1,1,0,292);
        assert(read_feedback(0) == FB_PENDING);
        bad_read(1);
        denali_feedback_observe(2,fault ? 5 : 3,fault,fault ? 27 : 49);
        assert(read_feedback(0) == FB_PENDING);
        bad_read(1);
        denali_feedback_observe(3,fault ? 18 : 34,fault ? 2 : 3,1);
        bad_read(0);
        copy_error = EFAULT;
        bad_read(1);
        copy_error = 0;
        tamper = 1;
        bad_read(1);
        tamper = 0;
        finish_feedback();
        assert(feedback_result == (fault ? FB_FAILED : FB_CHECKED));
        repeat_feedback();
        denali_feedback_state = fault ? FB_CHECKED : FB_FAILED;
        bad_read(2);
        denali_feedback_observe(3,34,3,1);
        assert(denali_feedback_state == FB_INVALID);
        bad_read(1);
    }
    assert(receipts > 20 && confirmed == 1 && refused == 1);
    assert(feedback_next(0,1,1,1,292) == FB_INVALID);
    assert(feedback_next(0,1,2,0,292) == FB_INVALID);
    assert(feedback_next(0,1,1,0,291) == FB_INVALID);
    assert(feedback_next(FB_PENDING,2,5,0,27) == FB_INVALID);
    assert(feedback_next(FB_PENDING,2,3,1,49) == FB_ERROR);
    assert(feedback_next(FB_PENDING,2,3,0,0) == FB_INVALID);
    assert(feedback_next(FB_PENDING,2,3,0,4097) == FB_INVALID);
    for (unsigned state = 0; state <= 10; ++state) {
        for (unsigned kind = 0; kind <= 4; ++kind) {
            for (unsigned a = 0; a < 3; ++a) for (unsigned b = 0; b < 5; ++b) for (unsigned c = 0; c < 3; ++c) {
                unsigned next = feedback_next(state, kind, a, b, c);
                assert((feedback_public(next) == FB_CHECKED) ==
                       (state == FB_READBACK && kind == 3 && a && b == 3 && c == 1));
            }
        }
    }
    return 0;
}
