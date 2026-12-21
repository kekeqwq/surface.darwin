/* Included only by the diskless DEVELOPMENT test derivative of SP11SamHidDevice.cpp.
 * Synthetic memory streams only. No serial hardware, user clients, or external reports. */
#if !defined(DENALI_TCG_HID) || !DEVELOPMENT || !defined(__arm64__)
#error "requires the ARM64 TCG HID test"
#endif
#define DENALI_COVER_TEST 1
#include "cover_stream.h"
#include <IOKit/hid/IOHIDInterface.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSSymbol.h>

extern "C" __attribute__((used,noinline)) void denali_hid_event(unsigned tag, uint64_t a, uint64_t b,
                                                               uint64_t c, uint64_t d, uint64_t e)
{
    __asm__ volatile("" : : "r"(tag), "r"(a), "r"(b), "r"(c), "r"(d), "r"(e) : "memory");
}

static unsigned mode, observedReports, received;
static IOService *client;
static IOHIDInterface *endpoint;
static struct cover_test test;
static struct sp11_sam_hid_sink receiver;

static bool denali_hid_abi(void)
{
    unsigned legacy = 0;
    const OSSymbol *name = OSSymbol::withCString("IOHIDDevice");
    auto *parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    if (name) name->release();
    PE_parse_boot_argn("tcghid", &mode, sizeof(mode));
    PE_parse_boot_argn("sam-legacy-mouse", &legacy, sizeof(legacy));
    denali_hid_event(1, parent ? parent->getClassSize() : 0, sizeof(IOHIDDevice), legacy, mode, 0);
    return parent && parent->getClassSize() == sizeof(IOHIDDevice) && sizeof(IOHIDDevice) == 208 &&
           legacy == 1 && (mode == 1 || mode == 2);
}

/* This test client is never published. Only open the sole interface created by our own fixture,
 * not a match by class, name or VID:PID in the global registry. Do not seize or issue features. */
extern "C" __attribute__((used,noinline)) void denali_hid_delivery(OSObject *target, AbsoluteTime stamp,
        IOMemoryDescriptor *report, IOHIDReportType type, UInt32 rid, void *ref)
{
    if (mode != 1 || !endpoint || !client || target != client || ref != endpoint || !stamp ||
        type != kIOHIDReportTypeInput || received != observedReports || received >= COVER_COUNT(sample_reports))
        panic("Denali HID: unexpected interrupt callback");
    const auto &packet = sample_reports[received];
    uint8_t bytes[9];
    if (!report || report->getLength() != packet.count || packet.count > sizeof(bytes) || rid != packet.bytes[0] ||
        report->readBytes(0, bytes, packet.count) != packet.count || memcmp(bytes, packet.bytes, packet.count))
        panic("Denali HID: interface payload");
    ++received;
}

static void openFixture()
{
    constexpr unsigned ready = kIOServiceRegisteredState | kIOServiceMatchedState | kIOServiceFirstMatchState;
    constexpr unsigned mask = ready | kIOServiceInactiveState;
    IOReturn result = gDevice->waitQuiet(5000000000ULL);
    auto *children = gDevice->getClientIterator();
    auto *child = children ? children->getNextObject() : nullptr;
    if (!result && child && child->metaCast("IOHIDInterface") && !children->getNextObject() && children->isValid()) {
        endpoint = static_cast<IOHIDInterface *>(child);
        endpoint->retain();
    }
    OSSafeReleaseNULL(children);
    denali_hid_event(8, unsigned(result), gDevice->getState() & mask, endpoint ? endpoint->getState() & mask : 0,
                     reinterpret_cast<uintptr_t>(endpoint), endpoint && endpoint->getProvider() == gDevice);
    if (!endpoint || endpoint->getProvider() != gDevice || (gDevice->getState() & mask) != ready ||
        (endpoint->getState() & mask) != ready || endpoint->isOpen() || gDevice->isOpen())
        panic("Denali HID: no exclusive synthetic interface");
    client = new IOService;
    if (!client || !client->init() || !client->attach(endpoint)) panic("Denali HID: test client attach");
    bool opened = endpoint->open(client, 0, denali_hid_delivery, endpoint);
    denali_hid_event(9, reinterpret_cast<uintptr_t>(client), opened, endpoint->isOpen(client),
                     gDevice->isOpen(client), endpoint->getMaxReportSize(kIOHIDReportTypeInput));
    if (!opened || !endpoint->isOpen(client) || !gDevice->isOpen(client)) panic("Denali HID: test client open");
}

/* Compare the actual pool buffer immediately after handleReport. No report bytes go to the log. */
extern "C" __attribute__((used,noinline)) void denali_hid_witness(IOService *owner, IOBufferMemoryDescriptor *buffer,
                                                                  uintptr_t count, IOReturn result)
{
    if (mode != 1 || owner != gDevice || observedReports >= COVER_COUNT(sample_reports) || !buffer)
        panic("Denali HID: unexpected submission");
    const auto &expected = sample_reports[observedReports++];
    bool equal = count == expected.count && count == buffer->getLength() && buffer->getBytesNoCopy() &&
                 !memcmp(buffer->getBytesNoCopy(), expected.bytes, count);
    denali_hid_event(4, observedReports, count, unsigned(result), equal, test.events);
    if (!equal || result != kIOReturnSuccess || received != observedReports) panic("Denali HID: report not delivered");
}

static void keyEvent(void *ctx, uint32_t page, uint32_t usage, uint32_t down)
{
    if (sample(static_cast<cover_test *>(ctx), 1, int32_t(page), int32_t(usage), down))
        receiver.on_key(receiver.ctx, page, usage, down);
}
static void pointerEvent(void *ctx, int32_t dx, int32_t dy, uint32_t buttons)
{
    if (sample(static_cast<cover_test *>(ctx), 2, dx, dy, buttons))
        receiver.on_ptr(receiver.ctx, dx, dy, buttons);
}
static void scrollEvent(void *ctx, int32_t a, int32_t b)
{
    if (sample(static_cast<cover_test *>(ctx), 3, a, b, 0)) receiver.on_scroll(receiver.ctx, a, b);
}

extern "C" __attribute__((used,noinline)) void sp11_sam_register_hid_sink(const struct sp11_sam_hid_sink *sink)
{
    if (!sink || !gDevice || !gRegistered || gTrackpad || sink->ctx != gDevice || receiver.ctx ||
        !sink->on_key || !sink->on_ptr || !sink->on_scroll || sink->mt2_ctx || sink->on_ptp_raw ||
        sp11_hid_started != 1 || sp11_hid_reports_sent || sp11_hid_reports_failed)
        panic("Denali HID: expected one relative sink");
    receiver = *sink;
    openFixture();
    auto number = [](const char *key) {
        auto *value = OSDynamicCast(OSNumber, gDevice->getProperty(key));
        return value ? value->unsigned32BitValue() : 0u;
    };
    auto *desc = OSDynamicCast(OSData, gDevice->getProperty("ReportDescriptor"));
    auto *transport = OSDynamicCast(OSString, gDevice->getProperty("Transport"));
    bool match = desc && desc->getLength() == sizeof(kSp11TypeCoverDescriptor) &&
                 !memcmp(desc->getBytesNoCopy(), kSp11TypeCoverDescriptor, sizeof(kSp11TypeCoverDescriptor));
    denali_hid_event(2, reinterpret_cast<uintptr_t>(gDevice), reinterpret_cast<uintptr_t>(gDevice->getProvider()),
                     match, desc ? desc->getLength() : 0, (gDevice->getState() & kIOServiceRegisteredState) != 0);
    denali_hid_event(3, number("VendorID"), number("ProductID"), number("MaxInputReportSize"),
                     gDevice->getProperty("HIDDefaultBehavior") == kOSBooleanTrue,
                     transport && transport->isEqualTo("Serial"));
    if (!match) panic("Denali HID: wrong registry descriptor");
    test.sink = {&test, keyEvent, pointerEvent, scrollEvent};
    int rc = run_samples(&test, 13, mode == 2);
    denali_hid_event(5, test.frames, test.ack, test.events, test.mismatches, unsigned(rc));
    denali_hid_event(6, sp11_hid_reports_sent, sp11_hid_reports_failed, observedReports,
                     test.parser.stats.bytes_in, test.parser.stats.bytes_skipped);
    denali_hid_event(7, test.parser.stats.frames_data_seq, test.parser.stats.frames_data_nsq,
                     test.parser.stats.rej_payload_crc, test.state.keys.nkeys, test.state.pad.prev_buttons);
    if (rc || observedReports != (mode == 1 ? COVER_COUNT(sample_reports) : 0) ||
        received != observedReports || sp11_hid_reports_sent != observedReports || sp11_hid_reports_failed)
        panic("Denali HID: incomplete fixture");
    endpoint->close(client, 0);
    denali_hid_event(10, received, endpoint->isOpen(client), gDevice->isOpen(client),
                     client->getProvider() == endpoint, endpoint->getProvider() == gDevice);
    if (endpoint->isOpen(client) || gDevice->isOpen(client)) panic("Denali HID: client still open");
    client->detach(endpoint);
    OSSafeReleaseNULL(client);
    OSSafeReleaseNULL(endpoint);
}
