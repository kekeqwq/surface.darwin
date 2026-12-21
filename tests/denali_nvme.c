/* Compile only for the host. Reuse upstream's memory-backed mocks without
 * editing its tests. stdin: synthetic LBA 1..33 from test_disk.denali(). */
#define main upstream_stage2_main
#include "test-sp11-unixnu-stage2.c"
#undef main

int main(void) {
    static uint8_t disk[MOCK_DISK_BYTES];
    static uint8_t dma[SP11_NVME_ARENA_BYTES];
    const size_t size = 33 * MOCK_LBA_BYTES;
    assert(fread(disk + MOCK_LBA_BYTES, 1, size, stdin) == size);
    assert(getchar() == EOF);
    struct mock_nvme mock = {
        .disk = disk, .dma_virt = dma, .dma_phys = MOCK_DMA_PHYS,
        .rp_vid = SP11_NVME_RP_VID, .rp_did = SP11_NVME_RP_DID, .rp_class = 0x060400,
        .ep_vid = SP11_NVME_EP_VID, .ep_did = SP11_NVME_EP_DID, .ep_class = 0x010802,
        .bar0_phys = 0x70200000, .cap = 0x010003ff,
    };
    struct sp11_nvme_ops ops = {
        .ctx = &mock, .ecam_rd32 = mock_ecam_rd32, .ecam_wr32 = mock_ecam_wr32,
        .bar_rd32 = mock_bar_rd32, .bar_wr32 = mock_bar_wr32,
        .now_us = mock_now_us, .delay_us = mock_delay_us,
    };
    struct sp11_nvme_pci_info pci;
    struct sp11_nvme_ctrl ctrl;
    assert(sp11_nvme_probe_ecam(&ops, true, &pci) == SP11_NVME_OK);
    assert(sp11_nvme_init(&ctrl, &ops, dma, MOCK_DMA_PHYS, sizeof(dma), &pci) == SP11_NVME_OK);
    /* Only the front metadata is backed. Model the actual Identify capacity;
     * never submit a data transfer outside the small mock backing array. */
    ctrl.total_lbas = UINT64_C(1024209543168) / 512;
    assert(ctrl.lba_bytes == 512 && sp11_nvme_parse_gpt(&ctrl) == SP11_NVME_OK);
    assert(ctrl.gpt_part_count == 2 && ctrl.gpt_valid);
    assert(ctrl.gpt_parts[0].first_lba == 2048 && ctrl.gpt_parts[1].first_lba == 1822720);
    for (unsigned n = 1; n <= 128; ++n) {
        assert(sp11_nvme_arm_write_fence(&ctrl, n, true, true) == SP11_NVME_ERR_FENCE);
        assert(!ctrl.allow_write && !ctrl.fence_armed);
    }
    uint8_t page[4096] = {0};
    assert(sp11_nvme_write(&ctrl, 2048, 8, page) == SP11_NVME_ERR_READONLY);
    assert(!ctrl.writes && !mock.flush_count);
    puts("PASS: R0 NVMe C core / synthetic Denali GPT / 128 targets refused, zero writes");
    return 0;
}
