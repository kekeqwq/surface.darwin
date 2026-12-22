#ifndef _IOUSERBLOCKSTORAGEDEVICE_H
#define _IOUSERBLOCKSTORAGEDEVICE_H
#include <IOKit/storage/IOBlockStorageDevice.h>
struct IOUserBlockStorageDevice_Methods { unsigned long reserved[8]; };
#define kMaxDeviceStringLength 256
struct DeviceString { char data[kMaxDeviceStringLength]; };
struct DeviceParams {
    uint64_t numOfBlocks;
    uint32_t blockSize;
    uint32_t maxIOSize;
    uint32_t numOfOutstandingIOs;
    uint32_t maxNumOfUnmapRegions;
    uint32_t minSegmentAlignment;
    uint8_t numOfAddressBits;
    bool isUnmapSupported;
    bool isFUASupported;
};
struct BlockRange { uint64_t startBlock; uint64_t numOfBlocks; };
#endif
