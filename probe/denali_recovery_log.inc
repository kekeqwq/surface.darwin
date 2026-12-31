/* Boot diagnostics only. No registry values, format arguments or kernel
 * pointers are copied to the display. Keep the last 14 APFS format offsets.
 */
static unsigned log_index, log_seen, log_found;
static unsigned log_slots[16];
extern "C" void denali_log_key(unsigned, unsigned);
extern "C" void denali_log_key(unsigned mask, unsigned found) {
    __atomic_fetch_or(&log_seen,mask,__ATOMIC_RELAXED);
    if (found) __atomic_fetch_or(&log_found,mask,__ATOMIC_RELAXED);
}
extern "C" void denali_log_fmt(uintptr_t);
extern "C" void denali_log_fmt(uintptr_t fmt) {
    const uintptr_t relative=fmt-0xfffffff007004000ULL;
    // Only the APFS text range. Check it against the final fileset when packaging.
    if (relative<0xd13700U || relative>=0xd69c02U) return;
    unsigned n=__atomic_fetch_add(&log_index,1U,__ATOMIC_RELAXED);
    __atomic_store_n(&log_slots[n&15U],unsigned(relative),__ATOMIC_RELEASE);
}
static void log_rows(uintptr_t base) {
    const unsigned n=__atomic_load_n(&log_index,__ATOMIC_ACQUIRE);
    char first[80]=" APFS    SEEN           FOUND          COUNT";
    hex(first+14,__atomic_load_n(&log_seen,__ATOMIC_RELAXED));
    hex(first+30,__atomic_load_n(&log_found,__ATOMIC_RELAXED));
    hex(first+45,n);
    render(base+2*width*4*rows,first,false);
    for (unsigned row=0;row<2;row++) {
        char line[80]=" LOG";
        for (unsigned col=0;col<7;col++) {
            const unsigned back=14-row*7-col;
            if (n>=back) hex(line+7+10*col,__atomic_load_n(&log_slots[(n-back)&15U],__ATOMIC_ACQUIRE));
        }
        render(base+(3+row)*width*4*rows,line,false);
    }
}
