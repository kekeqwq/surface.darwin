#include "IOUserBlockStorageDevice_kext.h"
kern_return_t IOUserBlockStorageDevice::MetaClass::Dispatch(const IORPC) { return 1; }
OSDefineMetaClassAndStructors(IOUserBlockStorageDevice, IOBlockStorageDevice)
IOPerfControlClient *IOUserBlockStorageDevice::getPerfControlClient(void) { return NULL; }
kern_return_t IOUserBlockStorageDevice::GetDeviceParams(struct DeviceParams *) { return 1; }
kern_return_t IOUserBlockStorageDevice::GetVendorString(struct DeviceString *) { return 1; }
kern_return_t IOUserBlockStorageDevice::GetProductString(struct DeviceString *) { return 1; }
kern_return_t IOUserBlockStorageDevice::GetRevisionString(struct DeviceString *) { return 1; }
kern_return_t IOUserBlockStorageDevice::GetAdditionalInfoString(struct DeviceString *) { return 1; }
kern_return_t IOUserBlockStorageDevice::ReportEjectability(bool *) { return 1; }
kern_return_t IOUserBlockStorageDevice::ReportRemovability(bool *) { return 1; }
kern_return_t IOUserBlockStorageDevice::ReportWriteProtection(bool *) { return 1; }
void IOUserBlockStorageDevice::CompleteIO(uint32_t, uint64_t, kern_return_t) {}
void IOUserBlockStorageDevice::Complete(uint32_t, kern_return_t) {}
kern_return_t IOUserBlockStorageDevice::RegisterDext(void) { return 1; }
kern_return_t IOUserBlockStorageDevice::DoAsyncUnmapPriv(uint32_t, struct BlockRange *, uint32_t) { return 1; }
kern_return_t IOUserBlockStorageDevice::DoAsyncUnmap(uint32_t, IOMemoryDescriptor *, uint32_t) { return 1; }
kern_return_t IOUserBlockStorageDevice::StartDev(IOService *, const DeviceParams *) { return 1; }
bool IOUserBlockStorageDevice::init(OSDictionary *) { return false; }
void IOUserBlockStorageDevice::free(void) {}
bool IOUserBlockStorageDevice::start(IOService *) { return false; }
void IOUserBlockStorageDevice::stop(IOService *) {}
bool IOUserBlockStorageDevice::willTerminate(IOService *, IOOptionBits) { return false; }
IOReturn IOUserBlockStorageDevice::doEjectMedia(void) { return 1; }
IOReturn IOUserBlockStorageDevice::doFormatMedia(uint64_t) { return 1; }
UInt32 IOUserBlockStorageDevice::doGetFormatCapacities(UInt64 *, UInt32) const { return 0; }
char *IOUserBlockStorageDevice::getVendorString(void) { return NULL; }
char *IOUserBlockStorageDevice::getProductString(void) { return NULL; }
char *IOUserBlockStorageDevice::getRevisionString(void) { return NULL; }
char *IOUserBlockStorageDevice::getAdditionalDeviceInfoString(void) { return NULL; }
IOReturn IOUserBlockStorageDevice::reportMaxValidBlock(uint64_t *) { return 1; }
IOReturn IOUserBlockStorageDevice::reportRemovability(bool *) { return 1; }
IOReturn IOUserBlockStorageDevice::reportWriteProtection(bool *) { return 1; }
IOReturn IOUserBlockStorageDevice::reportBlockSize(uint64_t *) { return 1; }
IOReturn IOUserBlockStorageDevice::reportEjectability(bool *) { return 1; }
IOReturn IOUserBlockStorageDevice::reportMediaState(bool *, bool *) { return 1; }
IOReturn IOUserBlockStorageDevice::doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64, IOStorageAttributes *, IOStorageCompletion *) { return 1; }
IOReturn IOUserBlockStorageDevice::doUnmap(IOBlockStorageDeviceExtent *, UInt32, IOStorageUnmapOptions) { return 1; }
IOReturn IOUserBlockStorageDevice::doSynchronize(UInt64, UInt64, IOStorageSynchronizeOptions) { return 1; }
IOReturn IOUserBlockStorageDevice::getWriteCacheState(bool *) { return 1; }
IOReturn IOUserBlockStorageDevice::setWriteCacheState(bool) { return 1; }
IOReturn IOUserBlockStorageDevice::requestIdle(void) { return 1; }
IOReturn IOUserBlockStorageDevice::doDiscard(UInt64, UInt64) { return 1; }
IOReturn IOUserBlockStorageDevice::doSetPriority(IOBlockStorageDeviceExtent *, UInt32, IOStoragePriority) { return 1; }
IOReturn IOUserBlockStorageDevice::doGetProvisionStatus(UInt64, UInt64, UInt32 *, IOBlockStorageProvisionDeviceExtent *, IOStorageGetProvisionStatusOptions) { return 1; }
