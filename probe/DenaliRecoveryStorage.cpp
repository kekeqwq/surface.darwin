/* Load the installed storage family before registering the source-built
 * read-only controller. The recovery root itself is XNU's md0.
 */
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <IOKit/IOLib.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void denali_block_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void denali_disk_init(void) __asm__("__GLOBAL__sub_I_DenaliRecoveryDisk.cpp");
extern "C" IOService *denali_recovery_disk(void);
extern "C" void d91_note(unsigned,unsigned);
extern "C" void native_source_storage_start(void);
extern "C" const OSMetaClass *native_source_storage_parent(void);

static const OSMetaClass *parentClass;
static IOService *samsung;
static bool attempted;

extern "C" const OSMetaClass *native_source_storage_parent(void) {
    if (!parentClass) panic("Denali recovery storage initialized too early");
    return parentClass;
}

static void loadRequired(const char *name, unsigned slot) {
    OSReturn r=OSKextLoadKextWithIdentifier(name);
    if (r!=kOSReturnSuccess) {
        d91_note(247,(slot<<24)|((unsigned)r&0xffffffU));
        panic("Denali recovery: load %s returned %x",name,r);
    }
}

extern "C" void native_source_storage_start(void) {
    if (attempted) return;
    attempted=true;
    d91_note(221,0);
    loadRequired("com.apple.iokit.IOStorageFamily",1);
    const OSSymbol *name=OSSymbol::withCString("IOBlockStorageDevice");
    parentClass=name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name) name->release();
    if (!parentClass || parentClass->getClassSize()!=sizeof(IOBlockStorageDevice)) {
        d91_note(247,0x02000000);
        panic("Denali recovery: IOBlockStorageDevice ABI");
    }
    d91_note(222,0);
    loadRequired("com.apple.filesystems.apfs",3);
    d91_note(223,0);
    void *handle=OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) panic("Denali recovery: metaclass registration");
    denali_block_init();
    denali_disk_init();
    const OSReturn r=OSMetaClass::postModLoad(handle);
    if (r!=kOSReturnSuccess) {
        d91_note(247,0x04000000|((unsigned)r&0xffffffU));
        panic("Denali recovery: class registration returned %x",r);
    }
    d91_note(224,0);
    OSDictionary *match=IOService::serviceMatching("IOPlatformExpertDevice");
    IOService *provider=match ? IOService::waitForMatchingService(match,5000000000ULL) : nullptr;
    if (!provider) { d91_note(247,0x05000000); return; }
    samsung=denali_recovery_disk();
    if (!samsung || !samsung->init() || !samsung->attach(provider) || !samsung->start(provider))
        d91_note(247,0x06000000);
}
