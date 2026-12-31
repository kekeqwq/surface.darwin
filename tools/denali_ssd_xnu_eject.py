"""Resume only an interrupted final eject on the same read-only SanDisk session. No file writes on media."""
import json
import os
import sys
from pathlib import Path

import denali_ssd_xnu_usb as rel
from denali_ssd_xnu_usb import WORK, SWITCH, current, store, usb
from r0 import require,sha
from sources import ROOT

LOG='dd8e1bc24fb862fccf0e1a61ab7a1beab67952953da5cbfdf68012f53639df5a'
ATTACH='cb83f80c76bf813700ed8180b1791d0a42abcc95e322cea2382d0a5073493823'


def finish():
    attachment,=WORK.glob('attachment-*.json')
    local,=WORK.glob('ssd-regs-usb-prior-*/'+Path(SWITCH.backup).name)
    out=WORK/'usb-readback.json'
    require(sha(WORK/'deploy.log')==LOG and sha(attachment)==ATTACH and not os.path.lexists(out),'other attempt')
    before,new=rel.inputs()
    prior=rel.predecessor()
    session=json.loads(attachment.read_bytes())
    whole,part=usb.find_target()
    def guard():
        require(current(whole,part,prior)==session,'different connection')
        return usb.mounted(whole,part,False)
    dev=guard()
    # deploy() reached diskutil eject only after both complete verification passes.
    # Recheck all new and rollback bytes on the same read-only session.
    after=before|new|{SWITCH.backup:before[usb.ACTIVE]}
    require(len(after)==168 and sha(local)==before[usb.ACTIVE] and not os.path.lexists(usb.MOUNT/SWITCH.pending),
            'bad backup or stage')
    for k in [*new,SWITCH.backup]:
        p=usb.MOUNT/k
        require(p.lstat().st_dev==dev and not p.is_symlink() and sha(p)==after[k], 'content drift')
    require(guard()==dev,'remounted')
    print('Same read-only attachment. Overlay and backup verified.',flush=True)
    print(usb.disk('eject',whole).decode().strip(),flush=True)
    require(not os.path.ismount(usb.MOUNT),'still mounted')
    store(out,{'before_sha256':before,'read_only_remount_sha256':after,'volume_uuid':usb.UUID,
               'whole_bytes':usb.SIZE,'disk_at_deployment':whole,'partition_at_deployment':part,
               'local_rollback':str(local.relative_to(ROOT)),'ejected':True,'hardware_execution':False,
               'internal_media_modified':False})
    print(out,len(after),'files verified',flush=True)


if __name__=='__main__':
    os.umask(0o077)
    require(len(sys.argv)==1,'no target arguments')
    finish()
