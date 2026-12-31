// SPDX-License-Identifier: BSD-2-Clause-Patent
// Surface Pro 11 (Denali) 26C91 software IOAESAccelerator using the working
// Yoga Slim 7x baseline policy (Snapdragon-Hackintosh X1ESoftwareAES and
// X1EBlockModes.hpp) for key selectors and block modes:
//   - every selector is accepted; a selector other than 0 is served by a
//     synthetic device key derived only from the selector value, so
//     AppleImage4's nonce selector 0x8a4 (2212) and FairPlay GID/UID selectors
//     can complete without any Apple hardware key service;
//   - CBC and ECB are served for synthetic keys, CTR stays software-key only;
//   - NIST SP800-38A CBC/ECB/CTR vectors and the descriptor interface
//     self-test must pass before the service registers.
// No UID, GID, serial number, chip identifier or other device identity is read.
#include "OriginalAESABI.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <libkern/crypto/aes.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wextern-c-compat"
#include <libkern/crypto/crypto_internal.h>
#pragma clang diagnostic pop
#include <corecrypto/cc.h>
#include <kern/task.h>

extern "C" {
volatile uint32_t native_aes_kat_status = 0;
volatile uint32_t native_aes_registered = 0;
volatile uint32_t native_aes_interface_status = 0;
volatile uint32_t native_aes_completed = 0;
volatile uint32_t native_aes_unsupported_key = 0;
volatile uint32_t native_aes_last_unsupported_selector = 0;
volatile uint32_t native_aes_nonce_key_uses = 0;
volatile uint32_t native_aes_fairplay_key_uses = 0;
volatile uint64_t native_aes_bytes = 0, native_aes_ticks = 0;
}

enum : uint32_t { kFairPlayLocalKeySelector = 0x899, kNonceEntangleSelector = 0x8a4 };

// Same synthetic key derivation as x1eFillSyntheticDeviceKey: the key bytes
// depend only on the selector value, never on a chip or board identity.
static bool fillSyntheticDeviceKey(const IOAESKeyData *request, IOAESKeyData *synthetic)
{
  if (!request || !synthetic || request->selector == 0) return false;
  synthetic->bits = (request->bits == 128 || request->bits == 192 || request->bits == 256) ? request->bits : 256;
  synthetic->selector = 0;
  const uint32_t sel = request->selector;
  for (size_t i = 0; i < sizeof(synthetic->bytes); ++i) {
    const unsigned n = static_cast<unsigned>(i);
    synthetic->bytes[i] = static_cast<unsigned char>(
        0xA5u ^ (n * 0x3Du) ^ ((sel >> ((n & 3u) * 8u)) & 0xFFu) ^ ((n & 1u) ? 0x08u : 0xA4u));
  }
  return true;
}

// 0 = kIOReturnSuccess, -1 = kIOReturnBadArgument, -2 = kIOReturnUnsupported.
// Policy from x1eValidateAesRequest:
//   - CBC (0/1) and ECB (2/3) for every selector; CTR (4/5) only for selector 0;
//   - ECB accepts a null IV, every other mode requires one;
//   - modes above CBC stay unavailable until the block-mode self-test passed.
static int validateRequest(bool modesReady, uint32_t selector, uint32_t bits,
                           uint64_t byteCount, bool hasIv, unsigned mode)
{
  if (byteCount == 0 || (byteCount & 15u) != 0) return -1;
  if (bits != 128u && bits != 192u && bits != 256u) return -1;
  if (mode > 5u) return -2;
  if (!modesReady && mode > 1u) return -2;
  if (selector != 0u && mode > 3u) return -2;
  const bool isEcb = (mode == 2u || mode == 3u);
  if (!isEcb && !hasIv) return -1;
  return 0;
}

static int cbc(const unsigned char *input, unsigned char *output, size_t bytes,
               unsigned char iv[16], const IOAESKeyData &key, unsigned operation)
{
  union { aes_encrypt_ctx encrypt; aes_decrypt_ctx decrypt; } context;
  unsigned char nextIV[16];
  int result;
  if (operation == 1u) {
    memcpy(nextIV, input + bytes - 16, 16);
    result = aes_decrypt_key(key.bytes, static_cast<int>(key.bits / 8), &context.decrypt);
    if (!result) result = aes_decrypt_cbc(input, iv, static_cast<unsigned>(bytes / 16), output, &context.decrypt);
  } else {
    result = aes_encrypt_key(key.bytes, static_cast<int>(key.bits / 8), &context.encrypt);
    if (!result) result = aes_encrypt_cbc(input, iv, static_cast<unsigned>(bytes / 16), output, &context.encrypt);
    if (!result) memcpy(nextIV, output + bytes - 16, 16);
  }
  if (!result) memcpy(iv, nextIV, 16);
  cc_clear(sizeof(context), &context);
  cc_clear(sizeof(nextIV), nextIV);
  return result;
}

// Block-mode dispatcher from X1EBlockModes.hpp: CBC via cbc(), ECB through
// one-block CBC calls with a zero IV, CTR through a counter block per 16 bytes.
static int runAES(const unsigned char *input, unsigned char *output, size_t bytes,
                  unsigned char iv[16], const IOAESKeyData &key, unsigned op)
{
  if (op == 0u || op == 1u) return cbc(input, output, bytes, iv, key, op);
  union { aes_encrypt_ctx encrypt; aes_decrypt_ctx decrypt; } context;
  static const unsigned char zeroIV[16] = {};
  int result = 0;
  if (op == 2u) {
    result = aes_encrypt_key(key.bytes, static_cast<int>(key.bits / 8), &context.encrypt);
    for (size_t off = 0; !result && off < bytes; off += 16) {
      result = aes_encrypt_cbc(input + off, zeroIV, 1U, output + off, &context.encrypt);
    }
  } else if (op == 3u) {
    result = aes_decrypt_key(key.bytes, static_cast<int>(key.bits / 8), &context.decrypt);
    for (size_t off = 0; !result && off < bytes; off += 16) {
      result = aes_decrypt_cbc(input + off, zeroIV, 1U, output + off, &context.decrypt);
    }
  } else if (op == 4u || op == 5u) {
    unsigned char ks[16];
    result = aes_encrypt_key(key.bytes, static_cast<int>(key.bits / 8), &context.encrypt);
    for (size_t off = 0; !result && off < bytes; off += 16) {
      result = aes_encrypt_cbc(iv, zeroIV, 1U, ks, &context.encrypt);
      if (result) break;
      for (size_t i = 0; i < 16; ++i) {
        output[off + i] = static_cast<unsigned char>(input[off + i] ^ ks[i]);
      }
      for (int i = 15; i >= 0; --i) {
        if (++iv[i] != 0) break;
      }
    }
    cc_clear(sizeof(ks), ks);
  } else {
    result = -1;
  }
  cc_clear(sizeof(context), &context);
  return result;
}

class NativeAES : public IOAESAccelerator {
  OSDeclareDefaultStructors(NativeAES)
  bool _modesReady = false;
public:
  bool start(IOService *) override;
  IOWorkLoop *getWorkLoop() const override { return IOService::getWorkLoop(); }
  IOReturn callPlatformFunction(const OSSymbol *name, bool wait, void *a, void *b, void *c, void *d) override {
    return IOService::callPlatformFunction(name, wait, a, b, c, d);
  }
  const char *getAlgorithmName() override { return "AES-CBC"; }
  bool isKeySupported(unsigned /*selector*/) override { return true; }
  unsigned getSupportedOptions() override { return _modesReady ? 5U : 1U; }
  IOReturn performAES(void *, void *, task_t, unsigned long long, IOAESIV *,
                     IOAESOperation, IOAESKeyData *, IOAESCompletion, void *) override;
  IOReturn performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long,
                     IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long,
                     unsigned long long, IOAESCompletion, void *) override;
};
OSDefineMetaClassAndStructors(NativeAES, IOAESAccelerator)

// NIST SP800-38A F.2.1/F.2.2 (CBC), F.1.1 (ECB), F.5.1 (CTR) and 192/256-bit CBC.
static bool blockModesKAT()
{
  const unsigned char input[64] = {
    0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
    0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
    0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
    0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10};
  const unsigned char expected[64] = {
    0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d,
    0x50,0x86,0xcb,0x9b,0x50,0x72,0x19,0xee,0x95,0xdb,0x11,0x3a,0x91,0x76,0x78,0xb2,
    0x73,0xbe,0xd6,0xb8,0xe3,0xc1,0x74,0x3b,0x71,0x16,0xe6,0x9e,0x22,0x22,0x95,0x16,
    0x3f,0xf1,0xca,0xa1,0x68,0x1f,0xac,0x09,0x12,0x0e,0xca,0x30,0x75,0x86,0xe1,0xa7};
  const unsigned char ecbExpected[16] = {
    0x3a,0xd7,0x7b,0xb4,0x0d,0x7a,0x36,0x60,0xa8,0x9e,0xca,0xf3,0x24,0x66,0xef,0x97};
  const unsigned char ctrExpected[32] = {
    0x87,0x4d,0x61,0x91,0xb6,0x20,0xe3,0x26,0x1b,0xef,0x68,0x64,0x99,0x0d,0xb6,0xce,
    0x98,0x06,0xf6,0x6b,0x79,0x70,0xfd,0xff,0x86,0x17,0x18,0x7b,0xb9,0xff,0xfd,0xff};
  const unsigned char ctrInit[16] = {
    0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff};
  IOAESKeyData key = {128, {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                           0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c}, 0};
  unsigned char iv[16], output[64];
  for (unsigned i = 0; i < 16; ++i) iv[i] = static_cast<unsigned char>(i);
  bool result = !runAES(input, output, 64, iv, key, 0u) && !memcmp(output, expected, 64) &&
                !memcmp(iv, expected + 48, 16);
  for (unsigned i = 0; i < 16; ++i) iv[i] = static_cast<unsigned char>(i);
  result = result && !runAES(output, output, 16, iv, key, 1u) &&
           !runAES(output + 16, output + 16, 48, iv, key, 1u) && !memcmp(output, input, 64) &&
           !memcmp(iv, expected + 48, 16);
  memset(iv, 0, sizeof(iv));
  result = result && !runAES(input, output, 16, iv, key, 2u) && !memcmp(output, ecbExpected, 16) &&
           !runAES(output, output, 16, iv, key, 3u) && !memcmp(output, input, 16);
  memcpy(iv, ctrInit, 16);
  result = result && !runAES(input, output, 32, iv, key, 4u) && !memcmp(output, ctrExpected, 32);
  memcpy(iv, ctrInit, 16);
  result = result && !runAES(output, output, 32, iv, key, 5u) && !memcmp(output, input, 32);
  const IOAESKeyData wideKeys[2] = {
    {192, {0x8e,0x73,0xb0,0xf7,0xda,0x0e,0x64,0x52,0xc8,0x10,0xf3,0x2b,0x80,0x90,0x79,0xe5,
           0x62,0xf8,0xea,0xd2,0x52,0x2c,0x6b,0x7b}, 0},
    {256, {0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
           0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4}, 0}};
  const unsigned char wideExpected[2][16] = {
    {0x4f,0x02,0x1d,0xb2,0x43,0xbc,0x63,0x3d,0x71,0x78,0x18,0x3a,0x9f,0xa0,0x71,0xe8},
    {0xf5,0x8c,0x4c,0x04,0xd6,0xe5,0xf1,0xba,0x77,0x9e,0xab,0xfb,0x5f,0x7b,0xfb,0xd6}};
  for (unsigned n = 0; n < 2; ++n) {
    for (unsigned i = 0; i < 16; ++i) iv[i] = static_cast<unsigned char>(i);
    result = result && !runAES(input, output, 16, iv, wideKeys[n], 0u) && !memcmp(output, wideExpected[n], 16);
    for (unsigned i = 0; i < 16; ++i) iv[i] = static_cast<unsigned char>(i);
    result = result && !runAES(output, output, 16, iv, wideKeys[n], 1u) && !memcmp(output, input, 16);
  }
  cc_clear(sizeof(key), &key);
  cc_clear(sizeof(iv), iv);
  cc_clear(sizeof(output), output);
  return result;
}

// Descriptor interface self-test. It also exercises one synthetic nonce
// selector request (ECB round trip) and leaves exactly one unsupported
// request in the driver statistic: the same synthetic selector with CTR (4).
static bool interfaceTest(NativeAES *provider)
{
  const unsigned char input[64] = {
    0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
    0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
    0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
    0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10};
  const unsigned char expected[64] = {
    0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d,
    0x50,0x86,0xcb,0x9b,0x50,0x72,0x19,0xee,0x95,0xdb,0x11,0x3a,0x91,0x76,0x78,0xb2,
    0x73,0xbe,0xd6,0xb8,0xe3,0xc1,0x74,0x3b,0x71,0x16,0xe6,0x9e,0x22,0x22,0x95,0x16,
    0x3f,0xf1,0xca,0xa1,0x68,0x1f,0xac,0x09,0x12,0x0e,0xca,0x30,0x75,0x86,0xe1,0xa7};
  IOAESKeyData key = {128, {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                           0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c}, 0};
  IOBufferMemoryDescriptor *source = IOBufferMemoryDescriptor::withCapacity(128, kIODirectionInOut);
  IOBufferMemoryDescriptor *destination = IOBufferMemoryDescriptor::withCapacity(128, kIODirectionInOut);
  IOAESIV publicIV;
  for (unsigned i = 0; i < 16; ++i) publicIV.bytes[i] = static_cast<unsigned char>(i);
  struct Completion { unsigned count; int status; } completion = {};
  auto callback = [](void *argument, int status) {
    Completion *state = static_cast<Completion *>(argument);
    state->count++;
    state->status = status;
  };
  unsigned char output[64] = {}, block[16] = {};
  bool interface = source && destination && source->writeBytes(16, input, 64) == 64 &&
    !provider->performAES(source, destination, 64, &publicIV, IOAESEncrypt, &key, 16, 32, callback, &completion) &&
    destination->readBytes(32, output, 64) == 64 && !memcmp(output, expected, 64) &&
    !memcmp(publicIV.bytes, expected + 48, 16) && completion.count == 1 && completion.status == 0;
  IOAESKeyData nonce = {128, {}, kNonceEntangleSelector};
  interface = interface && provider->isKeySupported(kNonceEntangleSelector) &&
    source && source->writeBytes(0, input, 16) == 16 &&
    !provider->performAES(source, destination, 16, nullptr, static_cast<IOAESOperation>(2), &nonce, 0, 0,
                          callback, &completion) &&
    destination->readBytes(0, block, 16) == 16 && completion.count == 2 && completion.status == 0 &&
    source->writeBytes(0, block, 16) == 16 &&
    !provider->performAES(source, destination, 16, nullptr, static_cast<IOAESOperation>(3), &nonce, 0, 0,
                          callback, &completion) &&
    destination->readBytes(0, block, 16) == 16 && !memcmp(block, input, 16) &&
    completion.count == 3 && completion.status == 0;
  interface = interface &&
    provider->performAES(source, destination, 64, &publicIV, static_cast<IOAESOperation>(4), &nonce, 0, 0,
                         callback, &completion) == kIOReturnUnsupported && completion.count == 3;
  interface = interface &&
    provider->performAES(source, destination, 64, &publicIV, IOAESEncrypt, &key, 16, 80,
                         callback, &completion) == kIOReturnBadArgument && completion.count == 3;
  for (unsigned i = 0; i < 16; ++i) publicIV.bytes[i] = static_cast<unsigned char>(i);
  interface = interface && !provider->performAES(const_cast<unsigned char *>(input), output, kernel_task,
    64, &publicIV, IOAESEncrypt, &key, nullptr, nullptr) && !memcmp(output, expected, 64);
  for (unsigned i = 0; i < 16; ++i) publicIV.bytes[i] = static_cast<unsigned char>(i);
  interface = interface && !provider->performAES(output, output, kernel_task, 64, &publicIV,
    IOAESDecrypt, &key, nullptr, nullptr) && !memcmp(output, input, 64) && !memcmp(publicIV.bytes, expected + 48, 16);
  native_aes_interface_status = interface ? 1 : 2;
  if (source) source->release();
  if (destination) destination->release();
  cc_clear(sizeof(key), &key);
  cc_clear(sizeof(nonce), &nonce);
  cc_clear(sizeof(output), output);
  cc_clear(sizeof(block), block);
  return interface;
}

bool NativeAES::start(IOService *provider)
{
  if (!g_crypto_funcs || !g_crypto_funcs->ccaes_cbc_encrypt || !g_crypto_funcs->ccaes_cbc_decrypt ||
      !IOService::start(provider)) return false;
  const bool vectors = blockModesKAT();
  _modesReady = vectors;
  const bool interface = vectors && interfaceTest(this);
  native_aes_kat_status = (vectors && interface) ? 1 : 2;
  if (native_aes_kat_status != 1) return false;
  __atomic_store_n(&native_aes_last_unsupported_selector, 0, __ATOMIC_RELAXED);
  setProperty("NativeAESSoftwareKeysOnly", true);
  setProperty("NativeAESYogaBaseline", true);
  native_aes_registered = 1;
  registerService();
  return true;
}

IOReturn NativeAES::performAES(IOMemoryDescriptor *input, IOMemoryDescriptor *output,
                              unsigned long long bytes, IOAESIV *iv, IOAESOperation operation,
                              IOAESKeyData *key, unsigned long long inputOffset,
                              unsigned long long outputOffset, IOAESCompletion callback, void *refcon)
{
  if (!input || !output || !key) return kIOReturnBadArgument;
  const unsigned mode = static_cast<unsigned>(operation);
  const int check = validateRequest(_modesReady, key->selector, key->bits, bytes, iv != nullptr, mode);
  if (check == -1) return kIOReturnBadArgument;
  if (check != 0) {
    if (key->selector) __atomic_store_n(&native_aes_last_unsupported_selector, key->selector, __ATOMIC_RELAXED);
    __atomic_fetch_add(&native_aes_unsupported_key, 1, __ATOMIC_RELAXED);
    return kIOReturnUnsupported;
  }
  IOAESKeyData localKey = {};
  const IOAESKeyData *activeKey = key;
  if (fillSyntheticDeviceKey(key, &localKey)) activeKey = &localKey;
  if (inputOffset > input->getLength() || bytes > input->getLength() - inputOffset ||
      outputOffset > output->getLength() || bytes > output->getLength() - outputOffset) {
    cc_clear(sizeof(localKey), &localKey);
    return kIOReturnBadArgument;
  }
  const uint64_t entered = mach_absolute_time();
  unsigned char *buffer = static_cast<unsigned char *>(IOMalloc(4096));
  if (!buffer) {
    cc_clear(sizeof(localKey), &localKey);
    return kIOReturnNoMemory;
  }
  IOReturn result = input->prepare();
  if (result) {
    IOFree(buffer, 4096);
    cc_clear(sizeof(localKey), &localKey);
    return result;
  }
  result = output->prepare();
  if (result) {
    input->complete();
    IOFree(buffer, 4096);
    cc_clear(sizeof(localKey), &localKey);
    return result;
  }
  unsigned char chaining[16];
  if (iv) memcpy(chaining, iv->bytes, 16);
  else memset(chaining, 0, 16);
  for (unsigned long long done = 0; done < bytes; ) {
    const size_t count = static_cast<size_t>(bytes - done > 4096 ? 4096 : bytes - done);
    if (input->readBytes(inputOffset + done, buffer, count) != count ||
        runAES(buffer, buffer, count, chaining, *activeKey, mode) ||
        output->writeBytes(outputOffset + done, buffer, count) != count) {
      result = kIOReturnIOError;
      break;
    }
    done += count;
  }
  if (!result) {
    if (iv && (mode < 2u || mode >= 4u)) memcpy(iv->bytes, chaining, 16);
    if (key->selector == kNonceEntangleSelector) __atomic_fetch_add(&native_aes_nonce_key_uses, 1, __ATOMIC_RELAXED);
    if (key->selector == kFairPlayLocalKeySelector) __atomic_fetch_add(&native_aes_fairplay_key_uses, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&native_aes_completed, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&native_aes_bytes, bytes, __ATOMIC_RELAXED);
    __atomic_fetch_add(&native_aes_ticks, mach_absolute_time() - entered, __ATOMIC_RELAXED);
  }
  cc_clear(4096, buffer);
  IOFree(buffer, 4096);
  cc_clear(sizeof(chaining), chaining);
  cc_clear(sizeof(localKey), &localKey);
  output->complete();
  input->complete();
  if (callback) {
    callback(refcon, result);
    return kIOReturnSuccess;
  }
  return result;
}

IOReturn NativeAES::performAES(void *input, void *output, task_t task, unsigned long long bytes,
                              IOAESIV *iv, IOAESOperation operation, IOAESKeyData *key,
                              IOAESCompletion callback, void *refcon)
{
  if (!task || !input || !output || !bytes) return kIOReturnBadArgument;
  IOMemoryDescriptor *source = IOMemoryDescriptor::withAddressRange(
      reinterpret_cast<mach_vm_address_t>(input), bytes, kIODirectionOut, task);
  IOMemoryDescriptor *destination = IOMemoryDescriptor::withAddressRange(
      reinterpret_cast<mach_vm_address_t>(output), bytes, kIODirectionIn, task);
  if (!source || !destination) {
    if (source) source->release();
    if (destination) destination->release();
    return kIOReturnNoMemory;
  }
  IOReturn result = performAES(source, destination, bytes, iv, operation, key, 0, 0, callback, refcon);
  source->release();
  destination->release();
  return result;
}
