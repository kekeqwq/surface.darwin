    if (!appleSystem) return 0;
    d91_note(232,0x90000000U);
    loadRequired("com.apple.driver.DiskImages",10);
    loadRequired("com.apple.driver.DiskImages.KernelBacked",11);
    loadRequired("com.apple.driver.DiskImages.RAMBackingStore",12);
    loadRequired("com.apple.driver.DiskImages.ReadWriteDiskImage",13);
    loadRequired("com.apple.driver.DiskImages.UDIFDiskImage",14);
    d91_note(232,0xa0000000U);
    IOService::getResourceService()->publishResource("com.apple.AppleDiskImageController.load",kOSBooleanTrue);
    OSDictionary *request=IOService::serviceMatching("IOHDIXController");
    IOService *controller=request ? IOService::waitForMatchingService(request,10000000000ULL) : nullptr;
    OSSafeReleaseNULL(request);
    if (!controller) return 0;
    denali_base_note(0x100000U);
    d91_note(232,0xb0000000U);
    if (!denali_ramfile_attach()) {
        controller->release();
        return 0;
    }
    denali_base_note(0x80000U);
    d91_note(232,0xc0000000U);
    IOReturn quiet=controller->waitQuiet(30000000000ULL);
    OSNumber *reply=OSDynamicCast(OSNumber,controller->getProperty("di-root-image-result"));
    unsigned status=reply ? reply->unsigned32BitValue() : unsigned(kIOReturnNotReady);
    controller->release();
    if (quiet!=kIOReturnSuccess || status) {
        d91_note(247,quiet!=kIOReturnSuccess ? unsigned(quiet):status);
        panic("Denali disk image attach failed %x/%x",quiet,status);
    }
    denali_base_note(0x40000U);
    d91_note(232,0xd0000000U);
