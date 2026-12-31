"""Private 27.3.1 build inputs. Pin the Apple Erase identity and bind all three trust caches to that release."""
import hashlib
import importlib.util
import json
import os
import plistlib
import sys
from pathlib import Path
from types import SimpleNamespace

import collection
import denali_26c91_images as images
import denali_ssd_xnu_bundle as cpu
import denali_26c91_profile as abi
from denali_26c91_images import BASE,BUILD,VERSION,URL,INDEX,PLIST
from denali_protection_usb import store
from r0 import require,sha,toml
from sources import ROOT,check

TOOL = '18622a6aad68f7f3389ebabc4b6a2e4179eeee12eb1878632e5706d906b368e7'
ABI_TEMPLATE = 'c2b2b644f6b022190ceba6708e8810d4e11088632ececf8f17a21cd705d0cb21'
KC = '0c825660283362c6cfaf03a042f4d3e819d1c83d75b9d8fef980db0965157b87'
PINS = {
    'KernelCache':'321f5be074bcac6e00c3f75574d43b8a0a00aa1582df569610c5b574d8633652',
    'DeviceTree':'0b222bf170e47e5ca415c5fea244e524e9a427cd2a4436d50e4ba75b18f16c57',
    'StaticTrustCache':'24f64ad4ac053b40ed244c3db3f40dd0e86254f24448c67351f910b39feb50e8',
    'Cryptex1,SystemTrustCache':'3cbee5c51211d7da87dd1aafd4b8988501ffa38ff81b004677cdeec7396a7996',
    'Cryptex1,AppTrustCache':'96c0c299ed764814e1c5a3c526105ff9691c36058411edc9e2eddefc9bfe1165',
    images.APP:'dce4486e4d8e380b32fff4500e10c60cd97ede2dccfa8a5e2b63f7a85d31a326'}


def profile():
    require(sha(collection.PROFILE)==ABI_TEMPLATE and sha(Path(collection.__file__))==TOOL,'other ABI recipe')
    p=toml(collection.PROFILE)
    # Reuse the board identity and list of providers only. The old registration address
    # is release-specific and cannot qualify a 26C91 collection.
    recipe = {k: p['kernel']['prelink'][k] for k in ('tool', 'kernel', 'roots')}
    return {'ipsw':{k:p['ipsw'][k] for k in ('product','device_class','chip_id','board_id','fetch')} |
                   {'url':URL,'version':VERSION,'build':BUILD},
            'kernel':{'prelink':recipe|{'kernelcache_sha256':KC}}}


def fetch():
    sys.path.insert(0,str(check('core')/'scripts'))
    from unixnu.ipsw import Ipsw,kernelcache
    ctx=SimpleNamespace(board=profile(),out_root=ROOT/'build')
    src=Ipsw(ctx,URL)
    try:
        require(src.stream.size==images.SIZE and src.cache==BASE and BASE.resolve()==BASE,'other IPSW')
        src.jobs=4
        items={}
        for k in (*PINS,images.SYSTEM,'OS'):
            n,size,_=src.info(k)
            z=src.zip.getinfo(n)
            m=src.identity['Manifest'][k]
            require(src.zip.namelist().count(n)==1 and len(m['Digest'])==48,'other member')
            items[k]={'path':n,'bytes':size,'compressed':z.compress_size,'offset':z.header_offset,
                      'crc32':f'{z.CRC:08x}','sha384':m['Digest'].hex(),'method':z.compress_type}
        conf=ctx.board['ipsw']
        doc={'version':VERSION,'build':BUILD,'source':URL,'product':conf['product'],'class':conf['device_class'],
             'size':src.stream.size,'manifest_sha256':PLIST,'components':items}
        BASE.mkdir(mode=0o700,parents=True,exist_ok=True)
        for n,data,pin in (('BuildManifest.plist',src.zip.read('BuildManifest.plist'),PLIST),
                           ('denali-restore.json',(json.dumps(doc,indent=2)+'\n').encode(),INDEX)):
            require(hashlib.sha256(data).hexdigest()==pin,'other Apple metadata')
            path=BASE/n
            if not os.path.lexists(path):
                with path.open('xb') as out:
                    out.write(data)
            images.private(path)
            require(sha(path)==pin,'other local index')
        for key,pin in PINS.items():
            path=BASE/Path(items[key]['path']).name
            if not os.path.lexists(path):
                require(not any(os.path.lexists(path.with_name(path.name+s)) for s in ('.partial','.json')),
                        'interrupted download, preserve it')
                require(src.extract(key)==path,'unexpected cache')
            images.private(path)
            require(sha(path)==pin,'other Apple component')
        require(sha(kernelcache(ctx,src))==KC,'incorrect kernelcache')
    finally:
        src.zip.close()
        src.stream.close()


def inputs():
    p=profile()
    items=images.index()
    manifest=plistlib.loads((BASE/'BuildManifest.plist').read_bytes())
    spec=p['ipsw']
    require(manifest['ProductVersion']==VERSION and manifest['ProductBuildVersion']==BUILD and
            spec['product'] in manifest['SupportedProductTypes'], 'wrong version or product')
    identity,=[d['Manifest'] for d in manifest['BuildIdentities'] if
               d['Info']['DeviceClass']==spec['device_class'] and d['Info']['RestoreBehavior']=='Erase' and
               d['Info']['Variant']=='Customer Erase Install (IPSW)' and
               int(d['ApChipID'],16)==spec['chip_id'] and int(d['ApBoardID'],16)==spec['board_id']]
    require(spec['fetch']==list(PINS)[:5] and len(items)==8, 'component selection')
    for key,item in items.items():
        require(identity[key]['Info']['Path']==item['path'] and identity[key]['Digest'].hex()==item['sha384'],
                'wrong component '+key)
        if key in PINS:
            path=BASE/Path(item['path']).name
            require(images.private(path).st_size==item['bytes'] and sha(path)==PINS[key] and
                    hashlib.sha384(path.read_bytes()).hexdigest()==item['sha384'],'different '+key)
    kc=BASE/'kernelcache.decompressed'
    images.private(kc)
    require(sha(kc)==KC,'wrong native input')
    return p['kernel']['prelink'],kc,items


def prelink(folder, *, denali_gop=False, denali_cover=False, denali_aes=False, image4_pair=False):
    subset,kc,items=inputs()
    upstream=abi.release(BASE,profile()['ipsw'],subset)
    # Keep the same 73 roots as the Surface S159 build for the diagnostic.
    # The additional keyboard, compression and network FS providers belong to the full build.
    spec=upstream['kernel']['prelink']|{'roots':subset['roots']}
    if image4_pair:
        # Both extensions are in the closure. Select both original sets of
        # matching properties so IOKit can match the defaults providers.
        require(denali_aes and 'com.apple.security.AppleImage4' in spec['roots'] and
                'com.apple.security.Image4' not in spec['roots'], 'unexpected Image4 root selection')
        spec['roots'] = [*spec['roots'],'com.apple.security.Image4']
    if denali_gop:
        spec['denali_gop']=True
    if denali_cover:
        require(denali_gop, 'Type Cover only with the local display provider')
        spec['denali_cover']=True
    if denali_aes:
        require(denali_cover, 'software AES only with the Denali Recovery profile')
        spec['denali_aes']=True
    tool=abi.kit(BASE,folder)
    # A private module instance keeps the historical release and replay tools unchanged.
    recipe=importlib.util.spec_from_file_location('collection_26c91',collection.__file__)
    c=importlib.util.module_from_spec(recipe)
    recipe.loader.exec_module(c)
    c.CACHE=BASE
    c.MEMBERS={k:(Path(items[k]['path']).name,PINS[k]) for k in list(PINS)[:5]}
    pinned_args=c.prelink_args

    def with_profile(tree,native,opts,cache):
        args=pinned_args(tree,native,opts,cache)
        require(args[2].name==tool.name and sha(args[2])==sha(tool),'different emitter')
        args[2]=tool
        return args
    c.prelink_args=with_profile
    c.build(folder,cpu.tcg.PROFILE,spec,kc)
    path=cpu.layout.fileset(folder)
    report=json.loads(path.with_name('verified.json').read_bytes())
    require(sha(path)==report['sha256'] and report['missing']==report['stubbed']==0 and
            report['branches']==(212 if denali_gop else 0)+(69 if denali_cover else 0)+(10 if denali_aes else 0) and
            report['members']==80 and report['closure']==87 and report['trust_sha256']==sha(path.with_name('kernel.macho.trustcache')),
            'incomplete collection')
    store(folder/'release.json',{'version':VERSION,'build':BUILD,'manifest_sha256':PLIST,'index_sha256':INDEX,
        'component_sha256':PINS,'decompressed_kernelcache':KC,'native_sha256':report['native_sha256'],
        'image_sha256':report['sha256'],'linked_trust_sha256':report['trust_sha256'],
        'release_profile':abi.PROFILE,'site_revisions':[abi.SITES16,abi.SITES17],
        'root_count':len(spec['roots']),'diagnostic_only':True,'hardware_execution':False,'installed':False})
    print('Collection',report['entry'],hex(report['bytes']),hex(report['text_delta']),
          report['trust_entries'],report['trust_sha256'],flush=True)
    return report


def stage_cpu():
    from denali_26c91_kpi import native_build
    abi.release(BASE,profile()['ipsw'],profile()['kernel']['prelink'])
    prelink(native_build())


if __name__=='__main__':
    os.umask(0o077)
    require(os.geteuid() and sys.argv[1:] in ([],['--fetch']),'release build only')
    if sys.argv[1:]:
        fetch()
    else:
        stage_cpu()
