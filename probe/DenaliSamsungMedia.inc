/* Report only the internal Samsung's own media chain, never any partition
 * name, BSD identifier, volume UUID, serial number or key. Called from the
 * startup sampling thread, never from the I/O callbacks or panic renderer.
 */
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <IOKit/storage/IOStorageDeviceCharacteristics.h>

static bool denali_ns1_started;
extern "C" unsigned denali_samsung_media(void);

static bool media_number(IOService *media, const char *property, uint64_t expected)
{
    OSObject *value=media->copyProperty(property);
    OSNumber *number=OSDynamicCast(OSNumber,value);
    bool valid=number && number->unsigned64BitValue()==expected;
    OSSafeReleaseNULL(value);
    return valid;
}

static unsigned denali_whole_status(IOService *disk)
{
    OSObject *whole=disk->copyProperty("Whole");
    bool present=whole==kOSBooleanTrue;
    OSSafeReleaseNULL(whole);
    if (!present || disk->isInactive()) return 0;
    unsigned result=0x100U;
    if (media_number(disk,"Size",2000409264ULL*512)) result|=0x200U;
    if (media_number(disk,"Preferred Block Size",512)) result|=0x400U;
    OSObject *name=disk->copyProperty("BSD Name");
    OSObject *majorValue=disk->copyProperty("BSD Major");
    OSObject *minorValue=disk->copyProperty("BSD Minor");
    OSString *label=OSDynamicCast(OSString,name);
    OSNumber *majorNumber=OSDynamicCast(OSNumber,majorValue);
    OSNumber *minorNumber=OSDynamicCast(OSNumber,minorValue);
    if (label && label->getLength()>4) result|=0x10000U;
    if (majorNumber && majorNumber->unsigned64BitValue()<256) result|=0x20000U;
    if (minorNumber && minorNumber->unsigned64BitValue()<0x1000000) result|=0x40000U;
    OSSafeReleaseNULL(minorValue);
    OSSafeReleaseNULL(majorValue);
    OSSafeReleaseNULL(name);
    OSObject *writable=disk->copyProperty("Writable");
    if (writable==kOSBooleanFalse) result|=0x01000000U;
    if (writable==kOSBooleanTrue) result|=0x02000000U;
    OSSafeReleaseNULL(writable);
    return result;
}

unsigned denali_samsung_media(void)
{
    if (!denali_ns1_started || !samsung || samsung->isInactive()) return 0;
    unsigned result=1;
    OSObject *properties=samsung->copyProperty(kIOPropertyDeviceCharacteristicsKey);
    OSDictionary *device=OSDynamicCast(OSDictionary,properties);
    if (device) {
        OSString *type=OSDynamicCast(OSString,device->getObject(kIOPropertyMediumTypeKey));
        if (type && type->isEqualTo(kIOPropertyMediumTypeSolidStateKey)) result|=2;
    }
    OSSafeReleaseNULL(properties);

    // IOBlockStorageDriver attaches its whole IOMedia as a direct child.
    // Use references held by the iterator, with no global disk-name search.
    OSIterator *drivers=samsung->getChildIterator(gIOServicePlane);
    if (!drivers) return result;
    unsigned matched=0, count=0;
    while (OSObject *obj=drivers->getNextObject()) {
        IOService *driver=OSDynamicCast(IOService,obj);
        if (!driver || driver->isInactive() || !driver->metaCast("IOBlockStorageDriver")) continue;
        result|=4;
        OSIterator *media=driver->getChildIterator(gIOServicePlane);
        if (!media) continue;
        while (OSObject *next=media->getNextObject()) {
            IOService *disk=OSDynamicCast(IOService,next);
            if (!disk || !disk->metaCast("IOMedia")) continue;
            const unsigned one=denali_whole_status(disk);
            if (one) { matched=one; ++count; }
        }
        media->release();
    }
    drivers->release();
    if (count==1) return result|matched;
    return count ? result|0x8000U : result;
}
