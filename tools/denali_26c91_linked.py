"""Bind the field 26C91 collection and the three actual launch data getters to their source artifacts."""
import json
import re
from pathlib import Path

import denali_26c91 as release
import denali_ssd_xnu_bundle as old
from denali_26c91_kpi import SYMS
from denali_ssd_xnu_bundle import NAMES, SSD, names, layout, tcg
from denali_protection_evidence import record
from r0 import require, sha
from sources import ROOT

OUTPUT=ROOT/'evidence/denali-26c91-linked.json'
WORK=ROOT/'build/release-kpi-p619nyn5'
FOLDER=WORK/tcg.PROFILE
IMAGE='d3efd46913b9b14004ef167632dd522c9176f40cb24398e0a41c67273e8d0406'
NATIVE='cd8c0eb180a614faddd9baa63a14318a67479fe1e08bb7c23a83d8b099a9818e'
MAP='d74264d0c5068824ec4932fa6168719111783dc11fc2a29390a679e221a2d5d6'
TRUST='6598cbb01d2b66d29b30556fdea481334a02919b507db08c08dcdf0d405b64a1'
DELTA=0x4654000
ENTRY=0x4ba0488
END=0x8814000
RELEASE='7e5d6796cd18aa003c5135f974a275b3d0248feb0092d4721129bee287ba8391'
REPORT='3b8a533c133f307ab41ed7799e17d797c3870af5b96b9f6dae1675e95b0ccbc3'


def symbols():
    path = FOLDER/'mach.development.map'
    lib = old.FOLDER/'armcpu/libArmCpu.a'
    require(sha(path)==MAP and sha(lib)==old.LIB and sha(FOLDER/'mach.development.bcm2837')==NATIVE and
            sha(layout.fileset(WORK))==IMAGE and sha(Path(old.build.__file__))==old.BUILDER, 'field inputs')
    text = path.read_text(errors='replace')
    libs = re.findall(r'^\[ *(\d+)\] (.*libArmCpu\.a\(ArmCpu\.o\))$',text,re.M)
    require(len(libs)==1 and libs[0][1]==str(lib)+'(ArmCpu.o)' and '_denali_window_' not in text and
            '_denali_sim_' not in text and '_denali_ec0_trial' not in text, 'driver or profile')
    keys = set(NAMES).union(SYMS).union(*layout.NEEDED.values())
    mapped = {}
    for a,n,o,k in re.findall(r'^0x([A-F0-9]+)\s+0x([A-F0-9]+)\s+\[ *(\d+)\] (\S+)$',text,re.M):
        if k in keys:
            require(k not in mapped and (k not in (names.ARM,names.MAP_GIC,names.PROBE,*SSD) or o==libs[0][0]),
                    'duplicate or foreign body')
            mapped[k] = (int(a,16)-layout.VA,int(n,16))
    require(set(mapped)==keys and len(set(NAMES))==len(NAMES)==89,'missing symbol')
    return mapped


def observed():
    earlier=ROOT/'evidence/denali-26c91.json'
    p=layout.fileset(WORK)
    trust=p.with_name('kernel.macho.trustcache')
    ref=p.with_name('verified.json')
    require(sha(earlier)=='309fb85d1517ade8477337aa2e8f822be0d57b16569a45d4f454f3539dc57621' and
            sha(WORK/'release.json')==RELEASE and sha(ref)==REPORT and sha(trust)==TRUST and
            trust.stat().st_size==451480 and p.stat().st_size==END, 'different release inputs')
    v=json.loads(ref.read_bytes())
    r=json.loads((WORK/'release.json').read_bytes())
    require(v['native_sha256']==NATIVE and v['sha256']==IMAGE and v['trust_sha256']==TRUST and
            v['missing']==v['stubbed']==v['branches']==0 and v['bytes']==END and v['members']==80 and
            v['closure']==87 and v['text_delta']==DELTA and int(v['entry'],16)==layout.VA+ENTRY and
            int(v['base'],16)==layout.VA and v['trust_entries']==[18577,144,87] and
            r['release_profile']==release.abi.PROFILE and r['version']=='27.3.1' and r['build']=='26C91' and
            r['component_sha256']==release.PINS and r['decompressed_kernelcache']==release.KC and
            r['image_sha256']==IMAGE and r['native_sha256']==NATIVE and r['linked_trust_sha256']==TRUST and
            r['root_count']==73 and r['diagnostic_only'] and not r['hardware_execution'] and not r['installed'],
            'unqualified collection')
    mapped=symbols()
    body=p.read_bytes()
    getters={}
    for key in SYMS:
        off,n=mapped[key]
        loc=off+DELTA
        require(n==20 and 0x492c000<=loc<loc+n<=0x5328000 and
                body[loc+n-4:loc+n]==bytes.fromhex('c0035fd6'),'not an expected getter')
        getters[key]=dict(offset=hex(loc),bytes=n,sha256=old.linked.span.digest(body[loc:loc+n]))
    return r|{'previous_attempt_sha256':sha(earlier),'link_map_sha256':MAP,'link_report_sha256':REPORT,
              'release_record_sha256':RELEASE,'cpu_library_sha256':old.LIB,
              'kernel_interface_sha256':release.abi.FILES['launch-kpi.patch'][1],
              'getter_bodies':getters,'closure':v['closure'],'members':v['members'],'bytes':END,
              'unresolved':v['missing'],'stubbed':v['stubbed'],'original_branches':v['branches'],
              'base':v['base'],'entry':v['entry'],'text_delta':hex(DELTA),
              'trust_cache_bytes':trust.stat().st_size,'trust_cache_entries':v['trust_entries'],
              'scope':'Surface S159 field observer with the 26C91 Apple inputs. No root volume or userspace.'}


if __name__=='__main__':
    record(OUTPUT,observed())
