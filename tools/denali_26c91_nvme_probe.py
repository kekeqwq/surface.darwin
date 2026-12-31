"""Start the read-only Samsung provider without depending on today's ESP or GPT."""
from denali_26c91_disk_kernel import substitute, one, require


def independent_media(out):
    src = out['ArmCpu.cpp']
    # Retain the same PCI function, controller capability tests, Identify
    # commands, queue ownership and DMA checks. Read both boundaries of
    # NS1 but let IOStorageFamily interpret the partition map.
    src = substitute(src, 'constexpr unsigned last=2000409263U, esp=',
                     'constexpr unsigned cc_on=', 'constexpr unsigned last=2000409263U;\n')
    src = substitute(src, 'static_assert(file>=esp', 'static_assert(sizeof(denali_ssd_arena)', '')
    src = one(src, 'static uint8_t mirror[4096]; // CPU only\n', '')
    src = substitute(src, 'static void remember(unsigned n)', 'struct Ring {', '')
    src = substitute(src, '    bool header(bool secondary)', '    __attribute__((noinline)) bool stop()', '''
    bool readable_geometry() {
        mark(185);
        if (!read(0,1)) return false;
        mark(186);
        return read(last,1);
    }
''')
    src = one(src, '!h.gpt() || !h.extent() || !h.original() ||', '!h.readable_geometry() ||')
    src = one(src, 'ssd_mark(200,h.completed,table_crc);', 'ssd_mark(200,h.completed,last);')
    require(all(x in src for x in ('ssd_load(ep,0)==0xa80b144dU', 'ssd_load(ep,0x10)==0x70300004U',
             'get(0,2)!=0x144d', 'get(0,8)!=last+1', 'data()[130]!=9', 'get(516,4)!=1',
             '!h.acquire() || !h.identify() || !h.readable_geometry()',
             '!h.valid_pages() || !h.ready() || !h.idle()', 'if (ns!=1 || d11)',
             'if (opcode==2)', 'else return fail(13,opcode)')) and
            src.count('submit(1,')==src.count('submit(1,2,')==1 and
            not any(x in src for x in ('h.gpt()', 'h.extent()', 'h.original()', 'table_crc', 'trial_seed')),
            'unexpected Samsung controller or command policy')
    provider = out['DenaliRecoveryDisk.cpp']
    require('reportWriteProtection(bool *ro) override { *ro=true;' in provider and
            'if (buffer->getDirection()!=kIODirectionIn) return kIOReturnNotWritable;' in provider,
            'expected read-only storage')
    out['ArmCpu.cpp'] = src
    return out
