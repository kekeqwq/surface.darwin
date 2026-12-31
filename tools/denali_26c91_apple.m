/* Create a fresh image using Apple's restore engine. No host disks or shared
 * folders are attached. No VM login, unattended setup or guest boot after install.
 * The Python launcher checks the complete IPSW and starts us in a new directory.
 */
#import <Foundation/Foundation.h>
#import <Virtualization/Virtualization.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <unistd.h>

static VZVirtualMachine *machine;
static VZMacOSInstaller *installer;
static dispatch_source_t clockSource;
static NSURL *folder;
static const uint64_t GiB=UINT64_C(1)<<30;
static const off_t capacity=100000000000LL;  // Tart --disk-size 100, decimal GB
static int reported=-1;
static uint64_t lastFree;

static void stop(const char *stage, NSError *error) __attribute__((noreturn));
static void stop(const char *stage, NSError *error) {
    fprintf(stderr,"Apple restore stopped at %s\n",stage);
    for (int n=0;n<5 && error;n++,error=error.userInfo[NSUnderlyingErrorKey])
        fprintf(stderr,"%s %ld %s\n", error.domain.UTF8String,(long)error.code,error.localizedDescription.UTF8String);
    exit(1);
}
static NSURL *item(NSString *name) { return [folder URLByAppendingPathComponent:name]; }
static uint64_t available(void) {
    struct statfs fs;
    if (statfs(".", &fs)) stop("host free space", nil);
    return (uint64_t)fs.f_bavail*fs.f_bsize;
}
static void save(NSData *bytes, NSString *name) {
    NSError *error=nil;
    if (!bytes.length || ![bytes writeToURL:item(name) options:NSDataWritingWithoutOverwriting error:&error])
        stop("write installation metadata",error);
}
static void tick(void) {
    @autoreleasepool {
        const int p=(int)(installer.progress.fractionCompleted*100.0);
        const uint64_t freeBytes=available();
        if (p!=reported || freeBytes/GiB!=lastFree/GiB) {
            struct stat st={0};
            if (lstat("disk.img",&st) || !S_ISREG(st.st_mode)) stop("target image",nil);
            printf("Apple installer %d%%, image %.2f GiB allocated, host %.2f GiB free\n",
                   p,(double)st.st_blocks*512/GiB,(double)freeBytes/GiB);
            reported=p;
            lastFree=freeBytes;
        }
        if (freeBytes<3*GiB && installer.progress.cancellable &&
            !installer.progress.cancelled && !installer.progress.finished) {
            fprintf(stderr,"Low host space, asking Apple installer to cancel\n");
            [installer.progress cancel];
        }
    }
}
static void restore(VZMacOSRestoreImage *image, NSURL *ipsw) {
    const NSOperatingSystemVersion ver=image.operatingSystemVersion;
    VZMacOSConfigurationRequirements *requirements=image.mostFeaturefulSupportedConfiguration;
    if (ver.majorVersion!=27 || ver.minorVersion!=3 || ver.patchVersion!=1 ||
        ![image.buildVersion isEqualToString:@"26C91"]) stop("release mismatch",nil);
    if (!image.supported || !requirements || !requirements.hardwareModel.supported)
        stop("restore image unsupported on this Mac",nil);
    if (requirements.minimumSupportedMemorySize>5*GiB || requirements.minimumSupportedCPUCount>4)
        stop("insufficient Mac resources",nil);
    printf("Apple framework accepted macOS 27.3.1 (26C91)\n");
    VZVirtualMachineConfiguration *config=[[VZVirtualMachineConfiguration alloc] init];
    config.CPUCount=4;
    config.memorySize=MAX(4*GiB,requirements.minimumSupportedMemorySize);
    config.bootLoader=[[VZMacOSBootLoader alloc] init];
    VZMacPlatformConfiguration *platform=[[VZMacPlatformConfiguration alloc] init];
    platform.hardwareModel=requirements.hardwareModel;
    platform.machineIdentifier=[[VZMacMachineIdentifier alloc] init];
    save(platform.hardwareModel.dataRepresentation,@"hardware.bin");
    save(platform.machineIdentifier.dataRepresentation,@"identifier.bin");
    NSError *error=nil;
    VZMacAuxiliaryStorage *aux=[[VZMacAuxiliaryStorage alloc] initCreatingStorageAtURL:item(@"aux.bin")
        hardwareModel:platform.hardwareModel options:0 error:&error];
    if (!aux) stop("auxiliary storage",error);
    platform.auxiliaryStorage=aux;
    config.platform=platform;
    VZMacGraphicsDeviceConfiguration *gfx=[[VZMacGraphicsDeviceConfiguration alloc] init];
    gfx.displays=@[[[VZMacGraphicsDisplayConfiguration alloc] initWithWidthInPixels:1280
        heightInPixels:800 pixelsPerInch:110]];
    config.graphicsDevices=@[gfx];
    config.keyboards=@[[[VZUSBKeyboardConfiguration alloc] init]];
    config.pointingDevices=@[[[VZUSBScreenCoordinatePointingDeviceConfiguration alloc] init]];
    config.entropyDevices=@[[[VZVirtioEntropyDeviceConfiguration alloc] init]];
    VZVirtioNetworkDeviceConfiguration *nic=[[VZVirtioNetworkDeviceConfiguration alloc] init];
    nic.attachment=[[VZNATNetworkDeviceAttachment alloc] init];
    config.networkDevices=@[nic];

    // Fixed name in a private empty work directory, O_EXCL also refuses symlinks.
    int fd=open("disk.img",O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0 || ftruncate(fd,capacity) || fsync(fd) || close(fd)) stop("new disk image",nil);
    VZDiskImageStorageDeviceAttachment *disk=[[VZDiskImageStorageDeviceAttachment alloc]
        initWithURL:item(@"disk.img") readOnly:NO error:&error];
    if (!disk) stop("attach image",error);
    config.storageDevices=@[[[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment:disk]];
    if (![config validateWithError:&error]) stop("configuration",error);
    machine=[[VZVirtualMachine alloc] initWithConfiguration:config queue:dispatch_get_main_queue()];
    installer=[[VZMacOSInstaller alloc] initWithVirtualMachine:machine restoreImageURL:ipsw];
    if (!installer) stop("installer creation",nil);
    clockSource=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());
    dispatch_source_set_timer(clockSource,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),2*NSEC_PER_SEC,NSEC_PER_SEC/5);
    dispatch_source_set_event_handler(clockSource,^{ tick(); });
    dispatch_resume(clockSource);
    [installer installWithCompletionHandler:^(NSError *e) {
        dispatch_source_cancel(clockSource);
        if (e) stop("install",e);
        tick();
        int result=open("disk.img",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
        struct stat st;
        if (result<0 || fstat(result,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=1 ||
            st.st_size!=capacity || !st.st_blocks || fsync(result) || close(result)) stop("final sync",nil);
        save([@"VZMacOSInstaller 27.3.1 26C91\n" dataUsingEncoding:NSUTF8StringEncoding],@"apple.completed");
        printf("VZMacOSInstaller completed. No additional boot requested.\n");
        exit(0);
    }];
}

int main(int argc,const char *argv[]) {
    @autoreleasepool {
        setbuf(stdout,NULL);
        umask(0077);
        if (argc!=2 || !getuid() || ![VZVirtualMachine isSupported]) stop("Apple silicon host",nil);
        struct stat st;
        if (lstat(".",&st) || st.st_uid!=getuid() || (st.st_mode&077)) stop("private directory",nil);
        folder=[NSURL fileURLWithPath:[NSFileManager defaultManager].currentDirectoryPath isDirectory:YES];
        NSURL *ipsw=[NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[1]]];
        if (![ipsw.lastPathComponent isEqualToString:@"UniversalMac_27.3.1_26C91_Restore.ipsw"] ||
            lstat(ipsw.fileSystemRepresentation,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=1 ||
            st.st_uid!=getuid() || st.st_size!=25731481818LL || (st.st_mode&0222)) stop("restore image",nil);
        [VZMacOSRestoreImage loadFileURL:ipsw completionHandler:^(VZMacOSRestoreImage *im,NSError *e) {
            if (e || !im) stop("Apple restore metadata",e);
            dispatch_async(dispatch_get_main_queue(),^{ restore(im,ipsw); });
        }];
        dispatch_main();
    }
}
