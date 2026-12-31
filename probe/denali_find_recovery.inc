#include <libkern/c++/OSNumber.h>
extern "C" int denali_recovery_name(char *,unsigned,unsigned *,unsigned *);
extern "C" int denali_recovery_name(char *dest,unsigned capacity,unsigned *majorOut,unsigned *minorOut) {
    const char *identity="@RECOVERY_UUID@";
    OSDictionary *rule=IOService::serviceMatching("IOMedia");
    OSDictionary *property=OSDictionary::withCapacity(1);
    OSString *uuid=OSString::withCString(identity);
    bool ready=rule && property && uuid && property->setObject("UUID",uuid)
        && rule->setObject("IOPropertyMatch",property);
    IOService *service=ready ? IOService::waitForMatchingService(rule,10000000000ULL) : nullptr;
    OSSafeReleaseNULL(uuid);
    OSSafeReleaseNULL(property);
    OSSafeReleaseNULL(rule);
    if (!service) return 0;
    bool found=false;
    for (unsigned i=0; i<200 && !found; ++i) {
        OSString *name=OSDynamicCast(OSString,service->getProperty("BSD Name"));
        OSNumber *mj=OSDynamicCast(OSNumber,service->getProperty("BSD Major"));
        OSNumber *mn=OSDynamicCast(OSNumber,service->getProperty("BSD Minor"));
        OSString *id=OSDynamicCast(OSString,service->getProperty("UUID"));
        if (name && mj && mn && id && id->isEqualTo(identity) &&
            name->getLength()+1<=capacity && name->getLength()>4 && mj->unsigned64BitValue()<256 &&
            mn->unsigned64BitValue()<0x1000000) {
            strlcpy(dest,name->getCStringNoCopy(),capacity);
            *majorOut=mj->unsigned32BitValue();
            *minorOut=mn->unsigned32BitValue();
            found=true;
        } else IOSleep(10);
    }
    service->release();
    return found ? 1 : 0;
}
