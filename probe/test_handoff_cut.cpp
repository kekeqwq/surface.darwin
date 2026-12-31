// Host-only prefix stops in the TCG fixture. No device, real HVC or next boot.
// The generated include ends before exercise() in the pinned 24-case host control.
#include <assert.h>
struct Interruption {};
static unsigned target, observed;
static int finish_result;
static void boundary(unsigned step) {
    assert(step == observed++);
    if (step == target) throw Interruption{};
}
#include "cut_chain.inc"

static uint32_t reference_ram[1024], reference_cfg[12];
static constexpr unsigned Control = 33, Stuck = 34;
static void run(unsigned stop_at) {
    target = stop_at;
    observed = 0;
    finish_result = -1; // Not returned, distinct from FINISH returning failure (0).
    prepare(stop_at == Stuck ? FinishStuck : Clean);
    assert(read_feedback(0) == FB_PENDING);
    denali_commit_stop();
    assert(!locked && events == 3 && stop_value == 1 && disabled && nvme[1] == 0x403);
    assert(!failed && ticketState == 2 && cycle_ready == 1 && denali_feedback_state == FB_CHECKED);
    assert(!memcmp(ticketNext, expected_next, 32) && !qualified && !opened);
    assert(!ctrl.allow_write && !ctrl.fence_armed && submits == completed && submits == 260);
    assert(ctrl.reads == 556 && ctrl.flushes == 3 && ctrl.writes == 34 && ram[0] == TICKET_BUSY && pci[1] == 2);
    finish_feedback();
    repeat_feedback();
    unsigned parked = 0;
    bool interrupted = false;
    try {
        restart_preflight();
        assert(false); // neither the simulated return nor the interruption is a normal return
    } catch (Interruption &) {
        interrupted = true;
    } catch (unsigned stage) {
        parked = stage;
    }
    assert(interrupted == (target < Control) && parked == (interrupted ? 0U : 135U));
    assert(observed == (interrupted ? target+1 : target == Stuck ? 27U : 33U));
    assert(copies == 4 && !refused && requests == 1 && finishes == 1 && !locked && !failed);
    assert(!ctrl.allow_write && !ctrl.fence_armed && disabled && submits == 260 && completed == 260);
    assert(ticketNumber == 0 && !qualified && !opened && nvme[1] == 0x403);
    if (target == Control) {
        assert(finish_result == 1 && resets == 1 && ticket_generation(ram) == 1 && !pci[1]);
        memcpy(reference_ram, ram, sizeof(ram));
        memcpy(reference_cfg, pci, sizeof(pci));
    }
    // Do not infer a whole-page match from the magic or from an EFI success code.
    const unsigned payload = target < 2 ? 0 : target <= 20 ? target-1 : 19;
    for (unsigned i = 1; i < TICKET_WORDS; ++i) assert(ram[i] == (i <= payload ? reference_ram[i] : 0U));
    assert(ram[0] == (target >= 23 ? TICKET_VALID : TICKET_BUSY));
    const bool same_ram = !memcmp(reference_ram, ram, sizeof(ram));
    const bool same_config = !memcmp(reference_cfg, pci, sizeof(pci));
    uint32_t saved[1024], saved_config[12];
    memcpy(saved, ram, sizeof(saved));
    memcpy(saved_config, pci, sizeof(saved_config));
    const int kept = attempt_loader(false);
    const unsigned kept_bars = bars;
    const int cleared = attempt_loader(true); // counterfactual, configuration COPY only
    assert(!memcmp(saved, ram, sizeof(saved)) && !memcmp(saved_config, pci, sizeof(saved_config)));
    assert(!ctrl.allow_write && !ctrl.fence_armed && submits == 260 && completed == 260);
    printf("%u %u %u %u %u %d %u %u %d %u %u %d %u %d %u\n", target, observed, unsigned(interrupted),
           parked, payload, ticket_generation(ram), pci[1], ticketState, finish_result, resets,
           unsigned(same_ram && same_config), kept, kept_bars, cleared, bars);
}

int main() {
    run(Control); // reference bytes, mock HVC deliberately returns -1
    run(Stuck);   // original failure after the last configuration write
    for (unsigned i = 0; i < Control; ++i) run(i);
    return 0;
}
