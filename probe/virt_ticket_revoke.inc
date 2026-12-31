/* One failed generation-zero transaction on QEMU virt only. Called under the
 * existing store lock after disabling NVMe, before the final STOP receipt.
 * Never restore a blank ticket: its BUSY contents must survive this action. */
#if !DEVELOPMENT || !defined(DENALI_TCG_COMMIT) || !defined(DENALI_TCG_TICKET) || !defined(DENALI_TCG_REVOKE)
#error "not a board or regular ticket driver"
#endif

enum { TICKET_REVOKING = 4, TICKET_REVOKED = 5, TICKET_UNCERTAIN = 6 };

extern "C" __attribute__((noinline,used)) void
denali_revoke_event(unsigned stage, unsigned state, unsigned command, unsigned stopped)
{
    __asm__ volatile("" : : "r"(stage), "r"(state), "r"(command), "r"(stopped) : "memory");
}

static bool ticketIdentity(unsigned command)
{
    return ticketCfg[0] == TICKET_PCI && ticketCfg[1] == command && ticketCfg[2] == 0xff0000 &&
        ticketCfg[4] == 0x1000d000 && ticketCfg[6] == (TICKET_BAR | 12) && !ticketCfg[7] &&
        ticketCfg[11] == 0x11001af4;
}

static void ticketRevoke(unsigned stopped)
{
    if (!failed || phase != 1 || ticketNumber || ticketState != 1) return;
    // Terminal even if any check fails. Do not authorize a retry or FINISH.
    ticketState = TICKET_UNCERTAIN;
    if (stopped != 1 || !enabled || qualified || opened || ctrl.allow_write || ctrl.fence_armed ||
        !cfg || !ticketCfg || !ticketRam || ticketCfg == cfg || ticketRam == cfg || ticketRam == ticketCfg ||
        ticket_generation(ticketWords) != 0) return;
    fence();
    if (cfg[0] != 0x00101b36 || (cfg[1] & 0xffff) != 0x403 || cfg[4] != 0x10008004 ||
        !ticketIdentity(2) || !ticketCheck(TICKET_BUSY)) return;
    fence();
    if (!ticketIdentity(2)) return;
    ticketState = TICKET_REVOKING;
    denali_revoke_event(1, ticketState, 2, stopped);
    ticketCfg[1] = 0; // 00:05.0 only. No BAR access, bus master change, or new ticket from here on.
    fence();
    const unsigned command = ticketCfg[1];
    ticketState = !command && ticketIdentity(0) ? TICKET_REVOKED : TICKET_UNCERTAIN;
    denali_revoke_event(2, ticketState, command, stopped);
}
