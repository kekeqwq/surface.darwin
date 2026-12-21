/* Only for a real exit callback. Never use with the returning rehearsal. */
#ifndef DENALI_MARKER_DISPATCH_H
#define DENALI_MARKER_DISPATCH_H
#include "denali_marker_gate.h"

/* Returning means the gate refused BEFORE even attempting EBS. */
void denali_marker_dispatch(const struct marker_request *request);
#endif
