#!/usr/bin/env python3
"""Host verification for AppleKeyStoreState crypto, keybag, file safeguards, and passcode policy."""
from pathlib import Path
import hashlib
import hmac
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def write_iokit_stubs(work: Path) -> None:
    (work / "IOKit").mkdir(exist_ok=True)
    (work / "IOKit/IOService.h").write_text(r'''
#pragma once
#include <cstdint>
#include <cstddef>
using UInt32 = uint32_t;
using task_t = void *;
using IOReturn = int;
constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnNotReady = -7;
constexpr IOReturn kIOReturnBadArgument = -8;
constexpr IOReturn kIOReturnNoSpace = -9;
constexpr IOReturn kIOReturnNoMemory = -10;
constexpr IOReturn kIOReturnError = -11;
constexpr IOReturn kIOReturnVMError = -12;
class OSDictionary {};
class OSObject { public: virtual ~OSObject() = default; void release() { delete this; } };
class IOMemoryDescriptor {
public:
    uint8_t bytes[4096]; size_t length = 4096;
    size_t getLength() const { return length; }
    IOReturn prepare() { return kIOReturnSuccess; }
    IOReturn complete() { return kIOReturnSuccess; }
    size_t writeBytes(size_t offset, const void *p, size_t n) {
        for (size_t i = 0; i < n; ++i) bytes[offset + i] = static_cast<const uint8_t *>(p)[i];
        return n;
    }
};
class IOService : public OSObject {
public:
    virtual bool start(IOService *) { return true; }
    virtual void stop(IOService *) {}
    void setName(const char *) {}
    bool setProperty(const char *, bool) { return true; }
    void registerService() {}
    virtual IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, class IOUserClient **) { return kIOReturnError; }
    virtual IOReturn newUserClient(task_t, void *, UInt32, class IOUserClient **) { return kIOReturnError; }
};
#define OSDeclareDefaultStructors(c) public: virtual ~c() override = default;
#define OSDefineMetaClassAndStructors(c, b)
''')
    (work / "IOKit/IOUserClient.h").write_text(r'''
#pragma once
#include "IOService.h"
struct IOExternalMethodDispatch {};
struct IOExternalMethodArguments {
    uint64_t *scalarInput = nullptr; uint32_t scalarInputCount = 0;
    uint64_t *scalarOutput = nullptr; uint32_t scalarOutputCount = 0;
    void *structureOutput = nullptr; uint32_t structureOutputSize = 0;
    IOMemoryDescriptor *structureOutputDescriptor = nullptr; uint32_t structureOutputDescriptorSize = 0;
    const void *structureInput = nullptr; uint32_t structureInputSize = 0;
};
class IOUserClient : public IOService {
public:
    bool initWithTask(task_t, void *, UInt32, OSDictionary *) { return true; }
    bool attach(IOService *) { return true; }
    void detach(IOService *) {}
    void terminate() {}
    virtual IOReturn clientClose() { return kIOReturnSuccess; }
    virtual IOReturn externalMethod(uint32_t, IOExternalMethodArguments *, IOExternalMethodDispatch * = nullptr,
                                    OSObject * = nullptr, void * = nullptr) { return kIOReturnError; }
};
''')


def expected_pbkdf2_hex(pw: bytes, salt: bytes, iters: int, dklen: int = 32) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw, salt, iters, dklen=dklen).hex()


def expected_blake2b_hex(msg: bytes, digest_size: int = 64) -> str:
    return hashlib.blake2b(msg, digest_size=digest_size).hexdigest()


def expected_hmac_hex(key: bytes, msg: bytes) -> str:
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def main() -> None:
    pbkdf2_vec = expected_pbkdf2_hex(b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 32)
    b2b_empty = expected_blake2b_hex(b"", 64)
    b2b_abc = expected_blake2b_hex(b"abc", 64)
    hmac_vec = expected_hmac_hex(b"Jefe", b"what do ya want for nothing?")

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        write_iokit_stubs(work)

        (work / "test_vectors_and_engine.cpp").write_text(r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "NativeKeyStoreCrypto.h"
#include "NativeKeyStoreKeybag.h"
#include "NativeKeyStoreKeybagFile.h"
#include "NativeKeyStorePasscodePolicy.h"

namespace crypto = unixnu::aks_crypto;
namespace kb = unixnu::aks_keybag;
namespace kbf = unixnu::aks_keybag_file;
namespace pol = unixnu::aks_policy;

static std::string toHex(const uint8_t *p, size_t n) {
    static const char d[] = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 0xf]);
    }
    return s;
}

static std::vector<uint8_t> fromHex(const char *hex) {
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        assert(false);
        return 0;
    };
    std::vector<uint8_t> out;
    size_t len = strlen(hex);
    assert((len % 2) == 0);
    for (size_t i = 0; i < len; i += 2) {
        out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    return out;
}

static void testCryptoVectors() {
    // SHA-256 ("abc")
    uint8_t dig[32];
    crypto::sha256(reinterpret_cast<const uint8_t *>("abc"), 3, dig);
    assert(toHex(dig, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // HMAC-SHA-256 RFC 4231 test case 2
    crypto::hmacSha256(reinterpret_cast<const uint8_t *>("Jefe"), 4,
                       reinterpret_cast<const uint8_t *>("what do ya want for nothing?"), 28, dig);
    assert(toHex(dig, 32) == "EXPECTED_HMAC");

    // PBKDF2-HMAC-SHA-256 (4096 iterations)
    assert(crypto::pbkdf2HmacSha256(
        reinterpret_cast<const uint8_t *>("passwordPASSWORDpassword"), 24,
        reinterpret_cast<const uint8_t *>("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 36,
        4096, dig, 32));
    assert(toHex(dig, 32) == "EXPECTED_PBKDF2");

    // FIPS 197 Appendix C.3 AES-256
    auto aesKey = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    auto aesPt  = fromHex("00112233445566778899aabbccddeeff");
    auto aesExp = fromHex("8ea2b7ca516745bfeafc49904b496089");
    uint8_t aesCt[16], aesDec[16];
    crypto::Aes256 aes(aesKey.data());
    aes.encryptBlock(aesPt.data(), aesCt);
    assert(memcmp(aesCt, aesExp.data(), 16) == 0);
    aes.decryptBlock(aesCt, aesDec);
    assert(memcmp(aesDec, aesPt.data(), 16) == 0);

    // RFC 3394 Section 4.6 (256-bit KEK, 256-bit key)
    auto kek = fromHex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    auto kwPt = fromHex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
    auto kwExp = fromHex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
    uint8_t kwOut[40], kwDec[32];
    assert(crypto::aes256KeyWrap(kek.data(), kwPt.data(), 32, kwOut));
    assert(memcmp(kwOut, kwExp.data(), 40) == 0);
    assert(crypto::aes256KeyUnwrap(kek.data(), kwOut, 40, kwDec));
    assert(memcmp(kwDec, kwPt.data(), 32) == 0);
    // Tampered wrap must fail and wipe output.
    kwOut[10] ^= 0x01;
    memset(kwDec, 0xaa, sizeof kwDec);
    assert(!crypto::aes256KeyUnwrap(kek.data(), kwOut, 40, kwDec));
    for (uint8_t b : kwDec) assert(b == 0);

    // BLAKE2b-512 (RFC 7693)
    uint8_t b2[64];
    crypto::blake2b(nullptr, 0, b2, 64);
    assert(toHex(b2, 64) == "EXPECTED_B2B_EMPTY");
    crypto::blake2b(reinterpret_cast<const uint8_t *>("abc"), 3, b2, 64);
    assert(toHex(b2, 64) == "EXPECTED_B2B_ABC");

    // Single-lane (p=1) Argon2id v1.3 cross-checked against OpenSSL 4.1.0 (t=3, m=32 KiB, out=32 B)
    // Note: RFC 9106 Section 5.3 uses p=4 (tag 0d640df5...); this engine targets single-lane p=1.
    uint8_t a2Pw[32], a2Salt[16], a2Sec[8], a2Ad[12], a2Out[32];
    memset(a2Pw, 0x01, sizeof a2Pw);
    memset(a2Salt, 0x02, sizeof a2Salt);
    memset(a2Sec, 0x03, sizeof a2Sec);
    memset(a2Ad, 0x04, sizeof a2Ad);
    size_t scratchSz = crypto::argon2idScratchBytes(32);
    std::vector<uint8_t> scratch(scratchSz);
    assert(crypto::argon2id(a2Pw, sizeof a2Pw, a2Salt, sizeof a2Salt,
                            3, 32, scratch.data(), scratch.size(),
                            a2Out, sizeof a2Out,
                            a2Sec, sizeof a2Sec, a2Ad, sizeof a2Ad));
    assert(toHex(a2Out, 32) == "3c944a05c2fc9c7e9432e506c83e0a5e950a872e8d1e378ac99a8e4de6bbaba5");
}

struct MockEnv {
    uint8_t slots[2][kb::kSlotSize] = {};
    uint64_t now = 1000;
    uint64_t rngCounter = 1;
    bool failWrites = false;
    enum { kLands, kTears, kLandsUnreported } nextWrite = kLands;
    uint32_t writes = 0;
    uint8_t devId[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
};

static bool mockRng(void *ctx, uint8_t *dst, size_t len) {
    auto *e = static_cast<MockEnv *>(ctx);
    for (size_t off = 0; off < len; off += 32) {
        uint8_t in[16];
        crypto::storeLe64(in, ++e->rngCounter);
        crypto::storeLe64(in + 8, e->now);
        uint8_t d[32];
        crypto::sha256(in, sizeof in, d);
        size_t take = (len - off < 32) ? (len - off) : 32;
        memcpy(dst + off, d, take);
    }
    return true;
}
static bool mockDevKey(void *ctx, uint8_t out[32]) {
    auto *e = static_cast<MockEnv *>(ctx);
    crypto::sha256(e->devId, sizeof e->devId, out);
    return true;
}
static uint64_t mockNow(void *ctx) { return static_cast<MockEnv *>(ctx)->now; }
static void *mockAlloc(void *, size_t n) { return calloc(1, n); }
static void mockFree(void *, void *p, size_t n) {
    crypto::wipeMemory(p, n);
    free(p);
}
static bool mockWrite(void *ctx, uint32_t idx, const uint8_t data[kb::kSlotSize]) {
    auto *e = static_cast<MockEnv *>(ctx);
    if (e->failWrites || idx > 1) return false;
    const auto fault = e->nextWrite;
    e->nextWrite = MockEnv::kLands;
    if (fault == MockEnv::kTears) {   // power lost, or an I/O error, in the middle of the write
        memcpy(e->slots[idx], data, 100);
        memset(e->slots[idx] + 100, 0xee, kb::kSlotSize - 100);
        return false;
    }
    memcpy(e->slots[idx], data, kb::kSlotSize);
    ++e->writes;
    return fault != MockEnv::kLandsUnreported;
}

static kb::KeybagCallbacks makeCb(MockEnv &e) {
    kb::KeybagCallbacks cb;
    cb.ctx = &e;
    cb.randomBytes = mockRng;
    cb.deviceKey = mockDevKey;
    cb.nowSeconds = mockNow;
    cb.allocScratch = mockAlloc;
    cb.freeScratch = mockFree;
    cb.writeSlot = mockWrite;
    return cb;
}

static void testKeybagLifecycle() {
    MockEnv env;
    auto cb = makeCb(env);
    kb::KeybagEngine engine;

    // 1. Fresh empty slots -> passwordless (sls=3, ss=6)
    assert(engine.loadFromSlots(env.slots[0], env.slots[1], cb) == kb::kStatusSuccess);
    assert(!engine.hasPasscode() && !engine.isLocked());
    assert(engine.lockState() == kb::kLockDisabled);
    assert(engine.stateFlags() == (kb::kStateNoPasscode | kb::kStateUnlockedSinceBoot));

    // 2. Initialize passwordless keybag -> wrap/unwrap A/B/C/D work, Class P returns NotFound
    assert(engine.initPasswordless(cb) == kb::kStatusSuccess);
    const uint8_t sampleKey[32] = {0x11, 0x22, 0x33, 0x44, 0x55};
    uint8_t blobA[kb::kWrapMaxBlobBytes], blobC[kb::kWrapMaxBlobBytes], blobP[kb::kWrapMaxBlobBytes];
    uint8_t plainOut[kb::kWrapMaxPlainBytes];
    size_t lenA = 0, lenC = 0, lenP = 0, pLen = 0;

    assert(engine.wrapKey(kb::kKeyClassAk, sampleKey, sizeof sampleKey, blobA, sizeof blobA, lenA) == kb::kStatusSuccess);
    assert(engine.wrapKey(kb::kKeyClassCk, sampleKey, sizeof sampleKey, blobC, sizeof blobC, lenC) == kb::kStatusSuccess);
    assert(engine.wrapKey(kb::kKeyClassAkpu, sampleKey, sizeof sampleKey, blobP, sizeof blobP, lenP) == kb::kStatusNotFound);

    // 3. Enable passcode with Argon2id (small 32 KiB x 2 passes for fast unit test)
    const uint8_t pw1[] = "s3cr3t-pass";
    uint8_t salt1[kb::kSaltBytes];
    mockRng(&env, salt1, sizeof salt1);
    kb::KdfParams a2Params{kb::kKdfArgon2id, 2, 32, 0};
    kb::PreparedKey prep1;
    assert(kb::KeybagEngine::derivePasscodeKey(cb, pw1, sizeof pw1 - 1, salt1, a2Params, prep1));
    assert(engine.commitPasscodeChange(nullptr, prep1, cb) == kb::kStatusSuccess);
    assert(engine.hasPasscode() && !engine.isLocked() && engine.lockState() == kb::kLockUnlocked);
    assert(engine.wrapKey(kb::kKeyClassAkpu, sampleKey, sizeof sampleKey, blobP, sizeof blobP, lenP) == kb::kStatusSuccess);

    // 4. Lock -> A, B, P blocked (0xe00002e2), C and D still readable
    assert(engine.lock() == kb::kStatusSuccess);
    assert(engine.isLocked() && engine.lockState() == kb::kLockLocked);
    assert(engine.unwrapKey(kb::kKeyClassAk, blobA, lenA, plainOut, sizeof plainOut, pLen) == kb::kStatusNotPermitted);
    assert(engine.unwrapKey(kb::kKeyClassAkpu, blobP, lenP, plainOut, sizeof plainOut, pLen) == kb::kStatusNotPermitted);
    assert(engine.unwrapKey(kb::kKeyClassCk, blobC, lenC, plainOut, sizeof plainOut, pLen) == kb::kStatusSuccess);
    assert(pLen == sizeof sampleKey && memcmp(plainOut, sampleKey, sizeof sampleKey) == 0);

    // 5. Wrong passcode escalation & backoff; bag wrap/unwrap NEVER returns 0xe007c008
    const uint8_t badPw[] = "wrong!";
    kb::PreparedKey badPrep;
    assert(kb::KeybagEngine::derivePasscodeKey(cb, badPw, sizeof badPw - 1, engine.activeSalt(),
                                               engine.activeKdfParams(), badPrep));
    for (uint32_t i = 1; i <= 4; ++i) {
        assert(engine.unlockWithPrepared(badPrep, cb) == kb::kStatusWrongPasscode);
        assert(engine.blockedRemainingSec(cb) == 0);
    }
    assert(engine.unlockWithPrepared(badPrep, cb) == kb::kStatusBlocked);
    assert(engine.blockedRemainingSec(cb) == 60);
    // While blocked, bag unwrap MUST return 0xe00002e2, NEVER 0xe007c008.
    int32_t unwrapRc = engine.unwrapKey(kb::kKeyClassAk, blobA, lenA, plainOut, sizeof plainOut, pLen);
    assert(unwrapRc == kb::kStatusNotPermitted && unwrapRc != kb::kStatusBlocked);
    assert(engine.unlockWithPrepared(prep1, cb) == kb::kStatusBlocked);  // even right passcode blocked during backoff

    // Verify backoff table directly
    assert(kb::backoffSecondsForFailures(4) == 0);
    assert(kb::backoffSecondsForFailures(5) == 60);
    assert(kb::backoffSecondsForFailures(6) == 300);
    assert(kb::backoffSecondsForFailures(7) == 900);
    assert(kb::backoffSecondsForFailures(8) == 900);
    assert(kb::backoffSecondsForFailures(9) == 3600);

    // Advance past backoff -> right passcode unlocks & clears failure counter
    env.now += 61;
    assert(engine.unlockWithPrepared(prep1, cb) == kb::kStatusSuccess);
    assert(!engine.isLocked() && engine.failedAttempts() == 0);
    assert(engine.unwrapKey(kb::kKeyClassAk, blobA, lenA, plainOut, sizeof plainOut, pLen) == kb::kStatusSuccess);
    assert(memcmp(plainOut, sampleKey, sizeof sampleKey) == 0);
    assert(engine.unwrapKey(kb::kKeyClassAkpu, blobP, lenP, plainOut, sizeof plainOut, pLen) == kb::kStatusSuccess);
    assert(memcmp(plainOut, sampleKey, sizeof sampleKey) == 0);

    // 6. Two-phase passcode change with write failure rollback
    const uint8_t pw2[] = "new-pass-42";
    uint8_t salt2[kb::kSaltBytes];
    mockRng(&env, salt2, sizeof salt2);
    kb::KdfParams pbParams{kb::kKdfPbkdf2Sha256, 0, 0, 1000};
    kb::PreparedKey prep2;
    assert(kb::KeybagEngine::derivePasscodeKey(cb, pw2, sizeof pw2 - 1, salt2, pbParams, prep2));
    env.failWrites = true;
    assert(engine.commitPasscodeChange(&prep1, prep2, cb) == kb::kStatusError);
    env.failWrites = false;
    // Old passcode still works!
    assert(engine.verifyWithPrepared(prep1, cb) == kb::kStatusSuccess);

    // Now succeed change -> existing blobs remain decryptable!
    assert(engine.commitPasscodeChange(&prep1, prep2, cb) == kb::kStatusSuccess);
    assert(engine.unwrapKey(kb::kKeyClassAk, blobA, lenA, plainOut, sizeof plainOut, pLen) == kb::kStatusSuccess);
    assert(memcmp(plainOut, sampleKey, sizeof sampleKey) == 0);
    assert(engine.unwrapKey(kb::kKeyClassAkpu, blobP, lenP, plainOut, sizeof plainOut, pLen) == kb::kStatusSuccess);
    assert(memcmp(plainOut, sampleKey, sizeof sampleKey) == 0);

    // 7. Enrollment of ownership tag + reload from disk with single-slot torn write
    uint8_t ownerTag[kb::kVerifierBytes] = {0xde, 0xad, 0xbe, 0xef};
    assert(engine.enrollOwnershipTag(ownerTag, cb) == kb::kStatusSuccess);
    assert(engine.hasOwnership());

    // Corrupt slot 1 (flip a byte) -> reload must recover slot 0!
    uint8_t savedSlot0[kb::kSlotSize], savedSlot1[kb::kSlotSize];
    memcpy(savedSlot0, env.slots[0], kb::kSlotSize);
    memcpy(savedSlot1, env.slots[1], kb::kSlotSize);
    env.slots[1][200] ^= 0xff;
    kb::KeybagEngine reloaded;
    assert(reloaded.loadFromSlots(env.slots[0], env.slots[1], cb) == kb::kStatusSuccess);
    assert(reloaded.hasPasscode() && reloaded.isLocked());
    assert(reloaded.generation() > 0);

    // Dual-slot corruption -> fail closed (0xe00002e2)
    env.slots[0][200] ^= 0xff;
    kb::KeybagEngine corrupt;
    assert(corrupt.loadFromSlots(env.slots[0], env.slots[1], cb) == kb::kStatusNotPermitted);
    assert(corrupt.isCorrupted() && corrupt.isLocked());
    assert(corrupt.unwrapKey(kb::kKeyClassCk, blobC, lenC, plainOut, sizeof plainOut, pLen) == kb::kStatusNotPermitted);

    // Restore intact slots and test passcode_reset=1 wipe
    memcpy(env.slots[0], savedSlot0, kb::kSlotSize);
    memcpy(env.slots[1], savedSlot1, kb::kSlotSize);
    assert(corrupt.reset(cb) == kb::kStatusSuccess);
    assert(!corrupt.isCorrupted() && !corrupt.hasPasscode() && corrupt.lockState() == kb::kLockDisabled);

    // Sync policy classification
    assert(kb::classifySyncError(0) == kb::SyncPolicy::FullOk);
    assert(kb::classifySyncError(22) == kb::SyncPolicy::FallbackFsync);
    assert(kb::classifySyncError(25) == kb::SyncPolicy::FallbackFsync);
    assert(kb::classifySyncError(45) == kb::SyncPolicy::FallbackFsync);
    assert(kb::classifySyncError(5) == kb::SyncPolicy::Error);

    // Keybag file attribute safeguard
    kbf::FileAttrs a{true, true, true, true, true, true, 0, 0100600, 1, kb::kDualSlotBytes};
    assert(kbf::validateKeybagAttrs(a, false) == 0);
    a.mode = 0100644;
    assert(kbf::validateKeybagAttrs(a, false) == 80);
    a.mode = 0100600;
    a.onExpectedDevice = false;
    assert(kbf::validateKeybagAttrs(a, false) == 18);
    a.onExpectedDevice = true;
    a.size = 0;
    assert(kbf::validateKeybagAttrs(a, false) == 96);
    assert(kbf::validateKeybagAttrs(a, true) == 0);

    // 8. PasscodePolicyEngine wired to real KeybagEngine verifier
    assert(engine.unlockWithPrepared(prep2, cb) == kb::kStatusSuccess);
    pol::PasscodePolicyEngine policy;
    struct PolCtx {
        MockEnv *env;
        kb::KeybagEngine *kb;
        kb::KeybagCallbacks cb;
    } pctx{&env, &engine, cb};
    pol::PolicyCallbacks pcb;
    pcb.ctx = &pctx;
    pcb.randomBytes = [](void *c, uint8_t *dst, size_t len) {
        return mockRng(static_cast<PolCtx *>(c)->env, dst, len);
    };
    pcb.nowSeconds = [](void *c) { return static_cast<PolCtx *>(c)->env->now; };
    pcb.hasPasscode = [](void *c) { return static_cast<PolCtx *>(c)->kb->hasPasscode(); };
    pcb.verifyPasscode = [](void *c, const uint8_t *s, size_t n) -> int32_t {
        auto *pc = static_cast<PolCtx *>(c);
        kb::PreparedKey pk;
        if (!kb::KeybagEngine::derivePasscodeKey(pc->cb, s, n, pc->kb->activeSalt(),
                                                 pc->kb->activeKdfParams(), pk)) return -1;
        return pc->kb->verifyWithPrepared(pk, pc->cb);
    };

    uint8_t h1[pol::kHandleBytes];
    assert(policy.createContext(pcb, h1, 60) == pol::kErrSuccess);
    assert(policy.rejectIfHardwareOnly(pol::CommandOp::SepControl) == pol::kErrNotSupported);
    assert(policy.rejectIfHardwareOnly(pol::CommandOp::KernelControl) == pol::kErrNotSupported);
    assert(policy.setEnv("biometry.state", pw2, 1) == pol::kErrNotSupported);
    assert(policy.setEnv("app.mode", pw2, 2) == pol::kErrSuccess);
    assert(policy.addCredential(h1, 99u, pw2, 3, pcb) == pol::kErrNotSupported);
    assert(policy.addCredential(h1, pol::kCredPassphraseEntered, badPw, sizeof badPw - 1, pcb) == pol::kErrSuccess);
    auto rFail = policy.verifyPolicy(h1, pol::RequirementKind::Passcode, pcb);
    assert(rFail.state == pol::RequirementState::NotSatisfied && rFail.status == pol::kErrAuthFailed);
    auto rBio = policy.verifyPolicy(h1, pol::RequirementKind::Biometry, pcb);
    assert(rBio.state == pol::RequirementState::NotSatisfied && rBio.status == pol::kErrNotSupported);
    assert(policy.addCredential(h1, pol::kCredPassphraseEntered, pw2, sizeof pw2 - 1, pcb) == pol::kErrSuccess);
    auto rOk = policy.verifyPolicy(h1, pol::RequirementKind::Passcode, pcb);
    assert(rOk.state == pol::RequirementState::Satisfied && rOk.status == pol::kErrSuccess);
    // Context expiry wipes secret
    env.now += 61;
    assert(!policy.containsCredential(h1, pol::kCredPassphraseEntered, pcb));
    auto st = policy.stats();
    assert(st.policiesPassed == 1 && st.policiesFailed == 2 && st.biometryRejected == 2 && st.sepRejected == 3);
}

// Class IDs follow keyclass_t: ak=6 ck=7 dk=8, this-device-only aku=9 cku=10 dku=11, akpu=12.
static void testKeyClassMapping() {
    MockEnv env;
    auto cb = makeCb(env);
    kb::KeybagEngine engine;
    assert(engine.loadFromSlots(env.slots[0], env.slots[1], cb) == kb::kStatusSuccess);
    const uint8_t pw[] = "class-map-pass";
    uint8_t salt[kb::kSaltBytes];
    mockRng(&env, salt, sizeof salt);
    kb::KdfParams params{kb::kKdfPbkdf2Sha256, 0, 0, 1000};
    kb::PreparedKey prep;
    assert(kb::KeybagEngine::derivePasscodeKey(cb, pw, sizeof pw - 1, salt, params, prep));
    assert(engine.commitPasscodeChange(nullptr, prep, cb) == kb::kStatusSuccess);

    uint8_t key[16], out[kb::kWrapMaxPlainBytes];
    for (unsigned i = 0; i < sizeof key; ++i) key[i] = static_cast<uint8_t>(0xa0 + i);
    size_t outLen = 0;

    // Version 1 envelopes for the same bag, recorded before the class table changed.
    struct V1Blob { uint32_t cls; const char *hex; };
    const V1Blob v1[] = {
        {6, "55584b570106000051d3a0245cb3041f2f70230d5bb9b71f267b2a30012ec84db212e48f9a7b263c"},
        {7, "55584b5701070000c41fd56b49b9104ca19725c05447269ef8700e62a9c6d52fc107ee0244659cd1"},
        {8, "55584b5701080000e78e59673126350015f442e5e751f322ea1ad8925c8d8e725e788f4823c478b0"},
        {9, "55584b57010900006043daf5a06fbf9a16182c0f3446830de55693fc1954b1eb872714335fc185bf"},
        {12, "55584b57010c0000e347ec1ba80a51a47c1f88a413a066b6725c7afee436b4ca612a15e91a337333"},
    };
    auto openV1 = [&](kb::KeybagEngine &e, bool locked = false) {
        for (const V1Blob &b : v1) {
            uint8_t raw[40];
            for (size_t i = 0; i < sizeof raw; ++i) {
                const char byteHex[3] = {b.hex[2 * i], b.hex[2 * i + 1], 0};
                raw[i] = static_cast<uint8_t>(strtoul(byteHex, nullptr, 16));
            }
            assert(kb::KeybagEngine::isKeybagBlob(raw, sizeof raw));
            const bool closed = locked && (b.cls == 6 || b.cls == 12);
            assert(e.unwrapKey(b.cls, raw, sizeof raw, out, sizeof out, outLen) ==
                   (closed ? kb::kStatusNotPermitted : kb::kStatusSuccess));
            if (closed) continue;
            assert(outLen == sizeof key && memcmp(out, key, sizeof key) == 0);
        }
    };
    openV1(engine);

    uint8_t blobs[13][kb::kWrapMaxBlobBytes];
    size_t lens[13] = {};
    for (uint32_t c = 6; c <= 12; ++c) {
        assert(engine.wrapKey(c, key, sizeof key, blobs[c], sizeof blobs[c], lens[c]) == kb::kStatusSuccess);
        assert(kb::KeybagEngine::isKeybagBlob(blobs[c], lens[c]));
    }
    assert(engine.wrapKey(13, key, sizeof key, out, sizeof out, outLen) == kb::kStatusNotFound);
    auto expectOpen = [&](kb::KeybagEngine &e, uint32_t c, bool readable) {
        const int32_t rc = e.unwrapKey(c, blobs[c], lens[c], out, sizeof out, outLen);
        assert(rc == (readable ? kb::kStatusSuccess : kb::kStatusNotPermitted));
        if (readable) assert(outLen == sizeof key && memcmp(out, key, sizeof key) == 0);
        uint8_t tmp[kb::kWrapMaxBlobBytes];
        size_t tmpLen = 0;
        assert(e.wrapKey(c, key, sizeof key, tmp, sizeof tmp, tmpLen) == rc);
    };
    for (uint32_t c = 6; c <= 12; ++c) expectOpen(engine, c, true);

    // Screen lock: only the WhenUnlocked classes (ak, aku, akpu) close.
    assert(engine.lock() == kb::kStatusSuccess);
    for (uint32_t c = 6; c <= 12; ++c) expectOpen(engine, c, c != 6 && c != 9 && c != 12);
    // Version 1 wrapped ck (7) with the class B key, which file class 2 loses at screen lock.
    openV1(engine, true);
    assert(engine.wrapKey(2, key, sizeof key, out, sizeof out, outLen) == kb::kStatusNotPermitted);

    // Restart: everything is closed until the first unlock, then both envelope versions open.
    kb::KeybagEngine rebooted;
    assert(rebooted.loadFromSlots(env.slots[0], env.slots[1], cb) == kb::kStatusSuccess);
    for (uint32_t c = 6; c <= 12; ++c) expectOpen(rebooted, c, false);
    assert(rebooted.unlockWithPrepared(prep, cb) == kb::kStatusSuccess);
    for (uint32_t c = 6; c <= 12; ++c) expectOpen(rebooted, c, true);
    openV1(rebooted);
}

static uint32_t slotVersion(const uint8_t *slot) { return crypto::loadLe32(slot + 4); }

// Whether `slot` alone, with the other one lost, opens for `uid` with `pass`.
static bool slotOpens(const uint8_t *slot, const char *pass, uint32_t uid);

struct UserBag {
    MockEnv env;
    kb::KeybagCallbacks cb = makeCb(env);
    kb::KeybagEngine engine;

    kb::PreparedKey derive(const char *pass, uint32_t uid, bool pending = false) {
        kb::PreparedKey k;
        const size_t n = strlen(pass);
        if (engine.hasPasscodeEntry(uid, pending)) {
            assert(kb::KeybagEngine::derivePasscodeKey(cb, reinterpret_cast<const uint8_t *>(pass), n,
                                                       engine.activeSalt(uid, pending), engine.activeKdfParams(uid, pending), k));
        }
        return k;
    }
    kb::PreparedKey fresh(const char *pass) {
        kb::PreparedKey k;
        uint8_t salt[kb::kSaltBytes];
        mockRng(&env, salt, sizeof salt);
        kb::KdfParams params{kb::kKdfPbkdf2Sha256, 0, 0, 1000};
        assert(kb::KeybagEngine::derivePasscodeKey(cb, reinterpret_cast<const uint8_t *>(pass), strlen(pass), salt, params, k));
        return k;
    }
    int32_t unlock(const char *pass, uint32_t uid) {
        const kb::PreparedKey pending = derive(pass, uid, true);
        return engine.unlockWithPrepared(derive(pass, uid), cb, uid, &pending);
    }
    int32_t verify(const char *pass, uint32_t uid) {
        const kb::PreparedKey pending = derive(pass, uid, true);
        return engine.verifyWithPrepared(derive(pass, uid), cb, uid, &pending);
    }
    int32_t set(uint32_t authUid, const char *auth, uint32_t uid, const char *pass) {
        const kb::PreparedKey pending = derive(auth, authUid, true);
        return engine.setUserPasscode(authUid, derive(auth, authUid), &pending, uid, fresh(pass), cb);
    }
    int32_t remove(uint32_t authUid, const char *auth, uint32_t uid) {
        const kb::PreparedKey pending = derive(auth, authUid, true);
        return engine.removeUserPasscode(authUid, derive(auth, authUid), &pending, uid, cb);
    }
    int32_t restart() { return engine.loadFromSlots(env.slots[0], env.slots[1], cb); }
    // A version 1 bag whose passcode every user shares.
    void startShared(const char *pass) {
        assert(restart() == kb::kStatusSuccess);
        assert(engine.commitPasscodeChange(nullptr, fresh(pass), cb) == kb::kStatusSuccess);
    }
    // The state after the first restart in the new format, with both users in it.
    void startUsers(const char *pass) {
        startShared(pass);
        assert(unlock(pass, 501) == kb::kStatusSuccess && unlock(pass, 502) == kb::kStatusSuccess);
        assert(restart() == kb::kStatusSuccess && unlock(pass, 501) == kb::kStatusSuccess);
    }
};

static bool slotOpens(const uint8_t *slot, const char *pass, uint32_t uid) {
    UserBag b;
    memcpy(b.env.slots[0], slot, kb::kSlotSize);
    assert(b.restart() == kb::kStatusSuccess);
    return b.unlock(pass, uid) == kb::kStatusSuccess;
}

// What the class keys protected before must stay readable through every change of passcode.
struct SavedItem {
    uint8_t key[16], blob[kb::kWrapMaxBlobBytes];
    size_t len = 0;
    explicit SavedItem(kb::KeybagEngine &e) {
        memset(key, 0x5c, sizeof key);
        assert(e.wrapKey(6, key, sizeof key, blob, sizeof blob, len) == kb::kStatusSuccess);
    }
    bool opens(kb::KeybagEngine &e) const {
        uint8_t out[kb::kWrapMaxPlainBytes];
        size_t n = 0;
        return e.unwrapKey(6, blob, len, out, sizeof out, n) == kb::kStatusSuccess && n == sizeof key && !memcmp(out, key, n);
    }
};

static void testUserPasscodes() {
    constexpr uint32_t shared = kb::kUidShared;
    {   // One passcode for the device keeps writing version 1, which older drivers read.
        UserBag b;
        b.startShared("first");
        assert(b.engine.lock() == kb::kStatusSuccess && b.unlock("first", shared) == kb::kStatusSuccess);
        assert(b.unlock("wrong", shared) == kb::kStatusWrongPasscode && b.unlock("first", shared) == kb::kStatusSuccess);
        assert(slotVersion(b.env.slots[0]) == 1 && slotVersion(b.env.slots[1]) == 1);
    }
    {   // Conversion: the first unlock by a known user copies the passcode to that user and leaves the version 1 slot alone.
        UserBag b;
        b.startShared("first");
        const SavedItem item(b.engine);
        assert(b.restart() == kb::kStatusSuccess);
        const uint32_t old = crypto::loadLe64(b.env.slots[0] + 16) > crypto::loadLe64(b.env.slots[1] + 16) ? 0 : 1;
        uint8_t before[kb::kSlotSize];
        memcpy(before, b.env.slots[old], sizeof before);
        assert(b.unlock("wrong", 501) == kb::kStatusWrongPasscode && b.unlock("first", 501) == kb::kStatusSuccess);
        const uint32_t kept = slotVersion(b.env.slots[0]) == 1 ? 0 : 1;
        assert(slotVersion(b.env.slots[kept]) == 1 && slotVersion(b.env.slots[1 - kept]) == 2);
        memcpy(before, b.env.slots[kept], sizeof before);
        assert(b.engine.keepsVersion1() && b.engine.hasOwnPasscode(501) && !b.engine.hasOwnPasscode(502));
        // Later writes in this boot go over the new slot, the old one stays byte for byte.
        assert(b.unlock("first", 502) == kb::kStatusSuccess && b.unlock("wrong", 501) == kb::kStatusWrongPasscode);
        assert(b.unlock("first", 501) == kb::kStatusSuccess && item.opens(b.engine));
        assert(!memcmp(before, b.env.slots[kept], sizeof before));
        // A change now would leave the old passcode in that slot, so it waits.
        assert(b.set(501, "first", 501, "second") == kb::kStatusNotReady && b.remove(501, "first", shared) == kb::kStatusNotReady);
        assert(b.engine.failedAttempts() == 0);
        // The slot is released by the first unlock of a bag that was read from the disk in the new format, not by reading it.
        assert(b.restart() == kb::kStatusSuccess && b.engine.keepsVersion1() && b.engine.isLocked());
        assert(b.unlock("wrong", 501) == kb::kStatusWrongPasscode && !memcmp(before, b.env.slots[kept], sizeof before));
        b.env.failWrites = true;
        assert(b.unlock("first", 501) == kb::kStatusSuccess && !b.engine.isLocked());
        b.env.failWrites = false;
        // Released, though not overwritten yet; the next restart or write does that.
        assert(b.unlock("first", 501) == kb::kStatusSuccess && !b.engine.keepsVersion1());
        assert(b.restart() == kb::kStatusSuccess && b.engine.keepsVersion1());
        assert(b.unlock("first", 501) == kb::kStatusSuccess && !b.engine.keepsVersion1());
        assert(slotVersion(b.env.slots[0]) == 2 && slotVersion(b.env.slots[1]) == 2 && item.opens(b.engine));
    }
    {   // Going back: with the new slot unreadable, as it is to an older driver, the version 1 slot still opens the items.
        UserBag b;
        b.startShared("first");
        const SavedItem item(b.engine);
        assert(b.restart() == kb::kStatusSuccess && b.unlock("first", 501) == kb::kStatusSuccess);
        b.env.slots[slotVersion(b.env.slots[0]) == 2 ? 0 : 1][600] ^= 1;
        assert(b.restart() == kb::kStatusSuccess && !b.engine.hasOwnPasscode(501));
        assert(b.unlock("first", 501) == kb::kStatusSuccess && item.opens(b.engine));
    }
    {   // A conversion that cannot be written still unlocks, and is tried again.
        UserBag b;
        b.startShared("first");
        assert(b.restart() == kb::kStatusSuccess);
        b.env.failWrites = true;
        assert(b.unlock("first", 501) == kb::kStatusSuccess && !b.engine.hasOwnPasscode(501) && !b.engine.isLocked());
        b.env.failWrites = false;
        assert(b.unlock("first", 501) == kb::kStatusSuccess && b.engine.hasOwnPasscode(501));
    }
    {   // Changing one user's passcode: both work until the new one is used, then only the new one; the other user is untouched.
        UserBag b;
        b.startUsers("first");
        const SavedItem item(b.engine);
        assert(b.set(501, "wrong", 501, "second") == kb::kStatusWrongPasscode && !b.engine.hasPasscodeEntry(501, true));
        assert(b.set(501, "first", 501, "second") == kb::kStatusSuccess && b.engine.hasPasscodeEntry(501, true));
        for (const char *pass : {"first", "second"}) {   // power lost before or after the account changed
            UserBag cut;
            memcpy(cut.env.slots, b.env.slots, sizeof cut.env.slots);
            assert(cut.restart() == kb::kStatusSuccess && cut.unlock(pass, 501) == kb::kStatusSuccess && item.opens(cut.engine));
        }
        assert(b.unlock("first", 501) == kb::kStatusSuccess && b.engine.hasPasscodeEntry(501, true));
        assert(b.engine.lock() == kb::kStatusSuccess && b.verify("second", 501) == kb::kStatusSuccess && b.engine.isLocked());
        // Neither slot holds the old passcode's wrapping any more.
        for (const uint8_t *slot : b.env.slots) assert(!slotOpens(slot, "first", 501) && slotOpens(slot, "second", 501));
        assert(!b.engine.hasPasscodeEntry(501, true) && b.unlock("first", 501) == kb::kStatusWrongPasscode);
        assert(b.unlock("second", 502) == kb::kStatusWrongPasscode && b.unlock("first", 502) == kb::kStatusSuccess);
        assert(b.restart() == kb::kStatusSuccess && b.unlock("second", 501) == kb::kStatusSuccess && item.opens(b.engine));
    }
    {   // A change that was given up is replaced by the next one.
        UserBag b;
        b.startUsers("first");
        assert(b.set(501, "first", 501, "typo") == kb::kStatusSuccess && b.set(501, "first", 501, "second") == kb::kStatusSuccess);
        assert(b.unlock("typo", 501) == kb::kStatusWrongPasscode && b.unlock("second", 501) == kb::kStatusSuccess);
        // The passcode that is still pending is accepted as the current one.
        assert(b.set(501, "second", 501, "third") == kb::kStatusSuccess && b.set(501, "third", 501, "fourth") == kb::kStatusSuccess);
        assert(b.unlock("second", 501) == kb::kStatusWrongPasscode && b.unlock("fourth", 501) == kb::kStatusSuccess);
        assert(b.unlock("third", 501) == kb::kStatusWrongPasscode);
    }
    {   // A write that fails changes nothing.
        UserBag b;
        b.startUsers("first");
        b.env.failWrites = true;
        assert(b.set(501, "first", 501, "second") == kb::kStatusError && !b.engine.hasPasscodeEntry(501, true));
        b.env.failWrites = false;
        assert(b.unlock("second", 501) == kb::kStatusWrongPasscode && b.unlock("first", 501) == kb::kStatusSuccess);
    }
    {   // Failures and their waiting time belong to one user, also across a restart.
        UserBag b;
        b.startUsers("first");
        for (int i = 0; i < 4; ++i) assert(b.unlock("wrong", 502) == kb::kStatusWrongPasscode);
        assert(b.unlock("wrong", 502) == kb::kStatusBlocked && b.unlock("first", 502) == kb::kStatusBlocked);
        assert(b.engine.failedAttempts(502) == 5 && b.engine.failedAttempts(501) == 0 && b.engine.failedAttempts() == 5);
        assert(b.unlock("first", 501) == kb::kStatusSuccess && b.unlock("first", 502) == kb::kStatusBlocked);
        assert(b.restart() == kb::kStatusSuccess && b.unlock("first", 502) == kb::kStatusBlocked);
        assert(b.unlock("first", 501) == kb::kStatusSuccess && b.set(502, "first", 502, "second") == kb::kStatusBlocked);
        b.env.now += 61;
        assert(b.unlock("first", 502) == kb::kStatusSuccess && b.engine.failedAttempts() == 0);
    }
    {   // Another user's passcode adds a user, but never replaces one.
        UserBag b;
        b.startUsers("first");
        const SavedItem item(b.engine);
        assert(b.set(501, "wrong", 503, "third") == kb::kStatusWrongPasscode && b.set(501, "first", 503, "third") == kb::kStatusSuccess);
        assert(b.set(501, "first", 502, "stolen") == kb::kStatusNotPermitted && b.unlock("first", 502) == kb::kStatusSuccess);
        assert(b.restart() == kb::kStatusSuccess && b.unlock("third", 503) == kb::kStatusSuccess && item.opens(b.engine));
        // Without the shared passcode a user who has none is refused and nobody is charged for it.
        assert(b.remove(501, "first", shared) == kb::kStatusSuccess && b.unlock("first", 504) == kb::kStatusNotFound);
        assert(b.unlock("first", shared) == kb::kStatusNotFound && b.engine.failedAttempts() == 0);
        for (const uint8_t *slot : b.env.slots) assert(!slotOpens(slot, "first", shared) && slotOpens(slot, "first", 501));
        assert(b.remove(501, "first", 503) == kb::kStatusSuccess && b.unlock("third", 503) == kb::kStatusNotFound);
        assert(b.remove(501, "first", 503) == kb::kStatusNotFound && b.remove(501, "first", 501) == kb::kStatusBadArgument);
        assert(b.unlock("first", 501) == kb::kStatusSuccess && b.unlock("first", 502) == kb::kStatusSuccess);
    }
    {   // The shared passcode stays with whoever uses it: changing it does not move the users who have their own.
        UserBag b;
        b.startUsers("first");
        const kb::PreparedKey old = b.derive("first", shared);
        assert(b.engine.commitPasscodeChange(nullptr, b.fresh("second"), b.cb) == kb::kStatusWrongPasscode);
        assert(b.engine.failedAttempts() == 0);
        assert(b.engine.commitPasscodeChange(&old, b.fresh("second"), b.cb) == kb::kStatusSuccess);
        assert(b.unlock("second", shared) == kb::kStatusSuccess && b.unlock("first", 501) == kb::kStatusSuccess);
        assert(b.engine.removePasscode(b.derive("second", shared), b.cb) == kb::kStatusUnsupported);
    }
    {   // A full table refuses another user and keeps the rest. The last entry is for changes of passcode.
        UserBag b;
        b.startUsers("first");
        uint32_t uid = 503;
        while (b.set(501, "first", uid, "x") == kb::kStatusSuccess) ++uid;
        assert(uid == 501 + kb::kMaxEntries - 2 && b.set(501, "first", uid, "x") == kb::kStatusNoSpace);
        assert(b.unlock("first", 900) == kb::kStatusSuccess && !b.engine.hasOwnPasscode(900));
        assert(b.set(501, "first", 501, "second") == kb::kStatusSuccess && b.unlock("second", 501) == kb::kStatusSuccess);
        assert(b.unlock("x", uid - 1) == kb::kStatusSuccess);
    }
    {   // No change before the conversion either: the version 1 slot would go on accepting the old passcode.
        UserBag b;
        b.startShared("first");
        assert(b.restart() == kb::kStatusSuccess && b.set(501, "first", 501, "second") == kb::kStatusNotReady);
        assert(slotVersion(b.env.slots[0]) == 1 && slotVersion(b.env.slots[1]) == 1);
        // Nor does the device passcode change while that slot is kept.
        assert(b.unlock("first", 501) == kb::kStatusSuccess && b.engine.keepsVersion1());
        const kb::PreparedKey old = b.derive("first", shared);
        assert(b.engine.commitPasscodeChange(nullptr, b.fresh("second"), b.cb) == kb::kStatusWrongPasscode);
        assert(b.engine.commitPasscodeChange(&old, b.fresh("second"), b.cb) == kb::kStatusNotReady && b.engine.failedAttempts() == 0);
    }
    {   // The list of users and the kept slot tell the three states apart; keepsVersion1() alone does not.
        const auto state = [](const UserBag &b) {
            uint32_t uids[kb::kMaxEntries], pending;
            const size_t n = b.engine.listUsers(uids, kb::kMaxEntries, pending);
            const bool onlyShared = n == 1 && uids[0] == shared;
            assert(onlyShared == !b.engine.hasUsers());
            return b.engine.keepsVersion1() ? 1 : onlyShared ? 0 : 2;   // waiting for confirmation, not started, complete
        };
        // The account's password became "second" while the bag still had "first" and no user had unlocked it in the new format.
        UserBag b;
        b.startShared("first");
        const SavedItem item(b.engine);
        assert(b.restart() == kb::kStatusSuccess && state(b) == 0);
        assert(b.unlock("second", 501) == kb::kStatusWrongPasscode && state(b) == 0 && b.engine.isLocked());
        // The state is refused before the passcode is looked at, so this does not tell whether "second" is the right one.
        assert(b.set(501, "first", 501, "second") == kb::kStatusNotReady && b.set(501, "second", 501, "third") == kb::kStatusNotReady);
        assert(b.engine.failedAttempts() == 1);
        UserBag other;
        memcpy(other.env.slots, b.env.slots, sizeof other.env.slots);
        // Way 1: the former password once more, a restart in between, then the change.
        assert(b.unlock("first", 501) == kb::kStatusSuccess && state(b) == 1 && item.opens(b.engine));
        assert(b.set(501, "first", 501, "second") == kb::kStatusNotReady);
        assert(b.restart() == kb::kStatusSuccess && state(b) == 1);
        assert(b.unlock("first", 501) == kb::kStatusSuccess && state(b) == 2);
        assert(b.set(501, "first", 501, "second") == kb::kStatusSuccess && b.unlock("second", 501) == kb::kStatusSuccess);
        assert(b.restart() == kb::kStatusSuccess && state(b) == 2 && b.unlock("second", 501) == kb::kStatusSuccess && item.opens(b.engine));
        // Way 2: a second user gives the former passcode, which lets the first one in with the password of the account.
        assert(other.restart() == kb::kStatusSuccess && state(other) == 0);
        assert(other.verify("first", 502) == kb::kStatusSuccess && state(other) == 1);
        assert(other.set(502, "first", 501, "second") == kb::kStatusSuccess && other.unlock("second", 501) == kb::kStatusSuccess);
        assert(other.restart() == kb::kStatusSuccess && state(other) == 1);
        assert(other.unlock("second", 501) == kb::kStatusSuccess && state(other) == 2 && item.opens(other.engine));
    }
    for (const auto fault : {MockEnv::kTears, MockEnv::kLandsUnreported}) {
        for (const bool shifted : {false, true}) {   // the version 1 slot is either of the two
            UserBag b;
            b.startShared("first");
            const SavedItem item(b.engine);
            if (shifted) assert(b.unlock("wrong", shared) == kb::kStatusWrongPasscode);
            assert(b.restart() == kb::kStatusSuccess && b.unlock("first", 501) == kb::kStatusSuccess);
            assert(b.restart() == kb::kStatusSuccess && b.engine.keepsVersion1());
            // The write that releases the version 1 slot fails, and so does the one after it: a good slot is left all the time.
            b.env.nextWrite = fault;
            assert(b.unlock("first", 501) == kb::kStatusSuccess && item.opens(b.engine));
            b.env.nextWrite = fault;
            assert(b.unlock("wrong", 501) == kb::kStatusWrongPasscode);
            {
                UserBag cut;
                memcpy(cut.env.slots, b.env.slots, sizeof cut.env.slots);
                assert(cut.restart() == kb::kStatusSuccess && cut.unlock("first", 501) == kb::kStatusSuccess && item.opens(cut.engine));
            }
            // A later change is the newest slot after a restart.
            assert(b.unlock("first", 501) == kb::kStatusSuccess && b.set(501, "first", 501, "second") == kb::kStatusSuccess);
            assert(b.unlock("second", 501) == kb::kStatusSuccess && b.restart() == kb::kStatusSuccess);
            assert(b.unlock("first", 501) == kb::kStatusWrongPasscode && b.unlock("second", 501) == kb::kStatusSuccess);
            assert(item.opens(b.engine));
        }
    }
    {   // A second conversion in one boot keeps its version 1 slot until a restart as well.
        UserBag b;
        b.startUsers("first");
        assert(b.remove(shared, "first", 501) == kb::kStatusSuccess && b.remove(shared, "first", 502) == kb::kStatusSuccess);
        assert(slotVersion(b.env.slots[0]) == 1 && slotVersion(b.env.slots[1]) == 1);
        assert(b.unlock("first", 501) == kb::kStatusSuccess && b.unlock("first", 501) == kb::kStatusSuccess);
        assert(b.engine.keepsVersion1() && slotVersion(b.env.slots[0]) != slotVersion(b.env.slots[1]));
    }
    {   // Two callers use the new passcode for the first time at once: the first one retires the old passcode, the second still opens.
        UserBag b;
        b.startUsers("first");
        assert(b.set(501, "first", 501, "second") == kb::kStatusSuccess && b.engine.lock() == kb::kStatusSuccess);
        const kb::PreparedKey current = b.derive("second", 501), pending = b.derive("second", 501, true);
        assert(b.engine.verifyWithPrepared(current, b.cb, 501, &pending) == kb::kStatusSuccess);
        assert(b.engine.unlockWithPrepared(current, b.cb, 501, &pending) == kb::kStatusSuccess && !b.engine.isLocked());
    }
    {   // A pending passcode that allows adding a user is thereby used, and the old one leaves both slots.
        UserBag b;
        b.startUsers("first");
        assert(b.set(501, "first", 501, "second") == kb::kStatusSuccess && b.set(501, "second", 503, "third") == kb::kStatusSuccess);
        for (const uint8_t *slot : b.env.slots) assert(!slotOpens(slot, "first", 501) && slotOpens(slot, "second", 501));
    }
}

static void testPerUserLockState() {
    UserBag b;
    b.startUsers("first");   // restarted, unlocked user 501 only
    assert(!b.engine.isLocked(501) && b.engine.isLocked(502));
    assert(b.engine.stateFlagsFor(501) == kb::kStateUnlockedSinceBoot);
    assert(b.engine.stateFlagsFor(502) == kb::kStateLocked);
    assert(b.engine.lockStateFor(501) == kb::kLockUnlocked);
    assert(b.engine.lockStateFor(502) == kb::kLockLocked);
    // Device/global state follows the entries: any unlocked entry keeps the device open.
    assert(!b.engine.isLocked() && b.engine.lockState() == kb::kLockUnlocked);
    assert(b.engine.stateFlags() == kb::kStateUnlockedSinceBoot);

    // Locking one user stops that user while leaving other entries untouched.
    assert(b.unlock("first", 502) == kb::kStatusSuccess);
    assert(!b.engine.isLocked(502));
    assert(b.engine.lockUser(501) == kb::kStatusSuccess);
    assert(b.engine.isLocked(501) && !b.engine.isLocked(502));
    assert(b.engine.lockStateFor(501) == kb::kLockLocked);
    assert(b.engine.stateFlagsFor(501) == (kb::kStateLocked | kb::kStateUnlockedSinceBoot));
    assert(!b.engine.isLocked());   // 502 still keeps the master key loaded
    // Locking the other user as well closes the device and wipes the volatile keys.
    assert(b.engine.lockUser(502) == kb::kStatusSuccess);
    assert(b.engine.isLocked() && b.engine.isLocked(501) && b.engine.isLocked(502));

    // Failure counters stay per user and clear only the user that verified.
    assert(b.unlock("wrong", 501) == kb::kStatusWrongPasscode);
    assert(b.engine.failedAttempts(501) == 1 && b.engine.failedAttempts(502) == 0);
    assert(b.unlock("first", 502) == kb::kStatusSuccess);
    assert(!b.engine.isLocked(502) && b.engine.isLocked(501));
    assert(b.engine.lockState() == kb::kLockUnlocked);   // device open, 501 closed

    // A restart clears the runtime unlocked/ever flags for every entry.
    assert(b.restart() == kb::kStatusSuccess);
    assert(b.engine.isLocked(501) && b.engine.isLocked(502) && b.engine.isLocked());
    assert(b.engine.stateFlagsFor(501) == kb::kStateLocked);
    assert(b.engine.lockStateFor(501) == kb::kLockLocked);
    assert(b.unlock("first", 502) == kb::kStatusSuccess);
    assert(b.engine.lockStateFor(502) == kb::kLockUnlocked);
    assert(b.engine.lockStateFor(501) == kb::kLockLocked);
    // Global lock clears all entries.
    assert(b.engine.lock() == kb::kStatusSuccess);
    assert(b.engine.isLocked() && b.engine.lockStateFor(501) == kb::kLockLocked &&
           b.engine.lockStateFor(502) == kb::kLockLocked);
}

// The clock is uptime, so a deadline recorded in one boot means nothing in the next.
static void testBackoffAcrossRestart() {
    MockEnv env;
    env.now = 3000;
    auto cb = makeCb(env);
    kb::KeybagEngine engine;
    assert(engine.loadFromSlots(env.slots[0], env.slots[1], cb) == kb::kStatusSuccess);
    const uint8_t pw[] = "restart-pass", bad[] = "restart-typo";
    uint8_t salt[kb::kSaltBytes];
    mockRng(&env, salt, sizeof salt);
    kb::KdfParams params{kb::kKdfPbkdf2Sha256, 0, 0, 1000};
    kb::PreparedKey prep, badPrep;
    assert(kb::KeybagEngine::derivePasscodeKey(cb, pw, sizeof pw - 1, salt, params, prep));
    assert(kb::KeybagEngine::derivePasscodeKey(cb, bad, sizeof bad - 1, salt, params, badPrep));
    assert(engine.commitPasscodeChange(nullptr, prep, cb) == kb::kStatusSuccess);

    auto restartAt = [&](uint64_t uptime, uint32_t wantFailures, uint32_t wantWait) {
        env.now = uptime;
        kb::KeybagEngine e;
        assert(e.loadFromSlots(env.slots[0], env.slots[1], cb) == kb::kStatusSuccess);
        assert(e.isLocked() && e.failedAttempts() == wantFailures);
        assert(e.blockedRemainingSec(cb) == wantWait);
    };
    for (int i = 0; i < 4; ++i) assert(engine.unlockWithPrepared(badPrep, cb) == kb::kStatusWrongPasscode);
    restartAt(30, 4, 0);
    env.now = 3000;
    assert(engine.unlockWithPrepared(badPrep, cb) == kb::kStatusBlocked);
    assert(engine.blockedRemainingSec(cb) == 60);

    // An early restart waits the full step once, not until the previous boot's uptime; a late one cannot skip it.
    restartAt(30, 5, 60);
    restartAt(90000, 5, 60);

    env.now = 30;
    kb::KeybagEngine rebooted;
    assert(rebooted.loadFromSlots(env.slots[0], env.slots[1], cb) == kb::kStatusSuccess);
    assert(rebooted.unlockWithPrepared(prep, cb) == kb::kStatusBlocked && rebooted.failedAttempts() == 5);
    env.now = 90;
    assert(rebooted.unlockWithPrepared(prep, cb) == kb::kStatusSuccess);
    restartAt(30, 0, 0);
}

int main() {
    testCryptoVectors();
    testKeybagLifecycle();
    testBackoffAcrossRestart();
    testKeyClassMapping();
    testUserPasscodes();
    testPerUserLockState();
    puts("PASS: crypto vectors (SHA-256, HMAC, PBKDF2, AES-256 FIPS197, RFC3394, BLAKE2b, Argon2id p=1), dual-slot keybag, and passcode policy");
    return 0;
}
'''.replace("EXPECTED_HMAC", hmac_vec)
           .replace("EXPECTED_PBKDF2", pbkdf2_vec)
           .replace("EXPECTED_B2B_EMPTY", b2b_empty)
           .replace("EXPECTED_B2B_ABC", b2b_abc))

        # Integration test against real NativeKeyStoreEvents.cpp with keybag mode enabled.
        (work / "callbacks_integration.cpp").write_text(r'''
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include "NativeKeyStoreCrypto.h"

static uint8_t gDisk[2][4096];
static uint64_t gClock = 2000;
static std::mutex gKbMutex;
static const uint8_t gId[8] = {10, 20, 30, 40, 50, 60, 70, 80};

int g_perUserMode = -1;
int g_perUserEnabled = -1;
extern "C" int native_aks_per_user_not_found(void) { return g_perUserMode; }
extern "C" int native_aks_per_user_enabled(void) { return g_perUserEnabled; }
extern "C" {
static uint32_t gCallerUid = 0;
static int gCallerIsLastatus = 0;
static int gNoPasscodeUnlocked = 0;
void test_set_caller_uid(uint32_t uid) { gCallerUid = uid; }
void test_set_caller_is_lastatus(int value) { gCallerIsLastatus = value; }
void test_set_no_passcode_unlocked(int value) { gNoPasscodeUnlocked = value; }
uint32_t native_aks_caller_uid(void) { return gCallerUid; }
int native_aks_caller_is_lastatus(void) { return gCallerIsLastatus; }
int native_aks_no_passcode_unlocked(void) { return gNoPasscodeUnlocked; }
const uint8_t *test_get_slot(uint32_t idx) { return gDisk[idx]; }
void native_aks_keybag_lock(void) { gKbMutex.lock(); }
void native_aks_keybag_unlock(void) { gKbMutex.unlock(); }
static bool gFailCopyin = false;
void test_set_fail_copyin(bool fail) { gFailCopyin = fail; }
int native_aks_keybag_copyin(uint64_t uaddr, void *dst, size_t len) {
    if (gFailCopyin || !uaddr || !dst) return 14;
    memcpy(dst, reinterpret_cast<const void *>(static_cast<uintptr_t>(uaddr)), len);
    return 0;
}
void native_keyevents_open_refused(void) { assert(false); }
bool native_aks_state_enabled(void) { return true; }
uint32_t native_aks_lock_state(void) { return 3; }
int native_aks_keybag_enabled(void) { return 1; }
int native_aks_passcode_reset(void) { return 0; }
uint64_t native_aks_keybag_now_seconds(void) { return gClock; }
bool native_aks_keybag_write_slot(uint32_t idx, const uint8_t data[4096]) {
    if (idx > 1) return false;
    memcpy(gDisk[idx], data, 4096);
    return true;
}
void *native_aks_keybag_alloc_scratch(size_t bytes) { return calloc(1, bytes); }
void native_aks_keybag_free_scratch(void *ptr, size_t bytes) {
    unixnu::aks_crypto::wipeMemory(ptr, bytes);
    free(ptr);
}
void native_aks_call(uint32_t, int32_t) {}
void native_aks_opened(void) {}
size_t native_aks_device_id(uint8_t *out, size_t cap) {
    if (cap < sizeof gId) return 0;
    memcpy(out, gId, sizeof gId);
    return sizeof gId;
}
}
''')
        (work / "test_integration.cpp").write_text(r'''
#include <string>
#include <initializer_list>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "IOKit/IOService.h"
#include "IOKit/IOUserClient.h"
#include "NativeKeyStoreEvents.cpp"

extern int g_perUserMode;
extern int g_perUserEnabled;
extern "C" const uint8_t *test_get_slot(uint32_t idx);
extern "C" void test_set_fail_copyin(bool fail);
extern "C" void test_set_caller_uid(uint32_t uid);
extern "C" void test_set_caller_is_lastatus(int value);
extern "C" void test_set_no_passcode_unlocked(int value);

static size_t packVerifyItem(uint8_t *out, const void *item0, uint32_t len0,
                             const void *item1 = nullptr, uint32_t len1 = 0) {
    // AppleKeyStore _aks_pack_data: LE u32 item count, then LE u32 length + payload padded to 4 bytes.
    size_t pos = 0;
    out[pos++] = 2; out[pos++] = 0; out[pos++] = 0; out[pos++] = 0;
    auto putItem = [&](const void *p, uint32_t l) {
        out[pos++] = static_cast<uint8_t>(l & 0xff);
        out[pos++] = static_cast<uint8_t>((l >> 8) & 0xff);
        out[pos++] = static_cast<uint8_t>((l >> 16) & 0xff);
        out[pos++] = static_cast<uint8_t>((l >> 24) & 0xff);
        if (p && l) {
            memcpy(out + pos, p, l);
            pos += l;
            uint32_t pad = (-l) & 3u;
            memset(out + pos, 0, pad);
            pos += pad;
        }
    };
    putItem(item0, len0);
    putItem(item1, len1);
    return pos;
}

static int64_t derInt(const uint8_t *buf, size_t n, const char *key) {
    const size_t kl = strlen(key);
    for (size_t i = 0; i + 2 + kl + 2 <= n; ++i) {
        if (buf[i] != 0x0c || buf[i + 1] != kl || memcmp(buf + i + 2, key, kl) != 0) continue;
        const size_t j = i + 2 + kl;
        if (buf[j] != 0x02 || buf[j + 1] == 0 || j + 2 + buf[j + 1] > n) return -99999;
        uint64_t v = 0;
        for (size_t k = 0; k < buf[j + 1]; ++k) v = (v << 8) | buf[j + 2 + k];
        return static_cast<int64_t>(v);
    }
    return -99999;
}

int main() {
    auto *dev = static_cast<AppleKeyStore *>(native_keyevents_allocate());
    assert(dev->start(nullptr));
    IOUserClient *c = nullptr;
    assert(dev->newUserClient(nullptr, nullptr, 0, nullptr, &c) == kIOReturnSuccess);

    // Load empty dual slots -> fresh passwordless keybag.
    assert(native_aks_keybag_load_slots(test_get_slot(0), test_get_slot(1)) == 0);

    // Passwordless keybag default (sls=3, ss=6) and the opt-in unlocked reporting used by seeded
    // macOS accounts (aks-nopass-unlocked / native_aks_no_passcode_unlocked): sls=0, ss=4, and the
    // no-passcode BioUnlock branch issues the same 30 s sls=7 token as the passcode branch.
    {
        auto stateField = [&](uint32_t sel, uint64_t handle, const char *key) {
            uint8_t out[256] = {};
            uint64_t in[1] = {handle};
            IOExternalMethodArguments a{in, 1, nullptr, 0, out, sizeof out};
            assert(c->externalMethod(sel, &a) == kIOReturnSuccess);
            return derInt(out, a.structureOutputSize, key);
        };
        uint64_t in0[1] = {0}, lockFlags[1] = {0};
        IOExternalMethodArguments a7{in0, 1, lockFlags, 1};
        assert(c->externalMethod(7, &a7) == kIOReturnSuccess && lockFlags[0] == 6);
        assert(stateField(17, 0, "sls") == 3 && stateField(17, 0, "ss") == 6);
        test_set_no_passcode_unlocked(1);
        assert(c->externalMethod(7, &a7) == kIOReturnSuccess && lockFlags[0] == 4);
        assert(stateField(17, 0, "sls") == 0 && stateField(17, 0, "ss") == 4);
        assert(stateField(35, 0, "sls") == 0 && stateField(35, 0, "ss") == 4);
        assert(native_aks_bio_unlocked() == kIOReturnSuccess);
        assert(stateField(17, 0, "sls") == 7 && (stateField(17, 0, "ss") & 0x10) != 0);
        bio_unlock_clear();
        test_set_no_passcode_unlocked(0);
        assert(c->externalMethod(7, &a7) == kIOReturnSuccess && lockFlags[0] == 6);
        assert(stateField(17, 0, "sls") == 3 && stateField(17, 0, "ss") == 6);
    }

    // Legacy wrap before passcode set (must still unwrap after passcode is set!).
    uint64_t wIn[2] = {0, 8}, wOut[1] = {0};
    uint8_t key[32];
    for (unsigned i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(0x30 + i);
    uint8_t legacyBlob[256], kbBlob[512], plain[256];
    IOExternalMethodArguments wLeg{wIn, 2, wOut, 1, legacyBlob, sizeof legacyBlob, nullptr, 0, key, sizeof key};
    assert(c->externalMethod(10, &wLeg) == kIOReturnSuccess && wLeg.structureOutputSize == 40);

    // sel=84 (aks_fv_owners_exist, sub_op=17, 4 scalar in, 0 scalar out, optional DER SEQUENCE{OCTET STRING} out).
    uint8_t fvDer[16] = {};
    uint64_t fvIn[4] = {17, 0, 0, 0};
    IOExternalMethodArguments fv{fvIn, 4, nullptr, 0, fvDer, sizeof fvDer};
    assert(c->externalMethod(84, &fv) == (IOReturn)0xe00002f0);
    assert(fv.structureOutputSize == 5 && fvDer[0] == 0x30 && fvDer[1] == 0x03 &&
           fvDer[2] == 0x04 && fvDer[3] == 0x01 && fvDer[4] == 0x00);

    // Set passcode via PBKDF2 kernel hook -> Class C & A wrap emits 'UXKW'.
    const uint8_t pw[] = "MacOS-Pass-27";
    assert(native_aks_set_passcode_kernel(nullptr, 0, pw, sizeof pw - 1, unixnu::aks_keybag::kKdfPbkdf2Sha256) == 0);
    bool hasPw = false, locked = false; uint32_t fails = 0, blocked = 0;
    native_aks_query_keybag_state(&hasPw, &locked, &fails, &blocked);
    assert(hasPw && !locked && fails == 0 && blocked == 0);

    // Legacy blob still unwraps cleanly!
    IOExternalMethodArguments uLeg{wIn, 2, nullptr, 0, plain, sizeof plain, nullptr, 0, legacyBlob, wLeg.structureOutputSize};
    assert(c->externalMethod(11, &uLeg) == kIOReturnSuccess && uLeg.structureOutputSize == 32);
    assert(memcmp(plain, key, 32) == 0);

    // New wrap uses 'UXKW' envelope.
    uint64_t wInA[2] = {0, 6};
    IOExternalMethodArguments wKb{wInA, 2, wOut, 1, kbBlob, sizeof kbBlob, nullptr, 0, key, sizeof key};
    assert(c->externalMethod(10, &wKb) == kIOReturnSuccess);
    assert(unixnu::aks_keybag::KeybagEngine::isKeybagBlob(kbBlob, wKb.structureOutputSize));

    // secd's ThisDeviceOnly classes (cku=10, dku=11) wrap through sel=10 as well.
    for (uint64_t cls = 10; cls <= 11; ++cls) {
        uint64_t wInU[2] = {0, cls};
        uint8_t blobU[512];
        IOExternalMethodArguments wU{wInU, 2, wOut, 1, blobU, sizeof blobU, nullptr, 0, key, sizeof key};
        assert(c->externalMethod(10, &wU) == kIOReturnSuccess && wOut[0] == cls);
        IOExternalMethodArguments uU{wInU, 2, nullptr, 0, plain, sizeof plain, nullptr, 0, blobU, wU.structureOutputSize};
        assert(c->externalMethod(11, &uU) == kIOReturnSuccess && memcmp(plain, key, 32) == 0);
    }

    // Lock via sel=8 -> unwrap Class A fails (0xe00002e2), empty unlock sel=9 fails (0xe00002e2).
    uint64_t devBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-3))};
    IOExternalMethodArguments lk{devBag, 1, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(8, &lk) == kIOReturnSuccess);
    IOExternalMethodArguments uKbLocked{wInA, 2, nullptr, 0, plain, sizeof plain, nullptr, 0, kbBlob, wKb.structureOutputSize};
    assert(c->externalMethod(11, &uKbLocked) == (IOReturn)0xe00002e2);
    IOExternalMethodArguments ulEmpty{devBag, 1, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(9, &ulEmpty) == (IOReturn)0xe00002e2);

    // Unlock via sel=9 with real passcode -> Class A unwraps cleanly!
    IOExternalMethodArguments ulOk{devBag, 1, nullptr, 0, nullptr, 0, nullptr, 0, pw, sizeof pw - 1};
    assert(c->externalMethod(9, &ulOk) == kIOReturnSuccess);
    IOExternalMethodArguments uKbOk{wInA, 2, nullptr, 0, plain, sizeof plain, nullptr, 0, kbBlob, wKb.structureOutputSize};
    assert(c->externalMethod(11, &uKbOk) == kIOReturnSuccess && uKbOk.structureOutputSize == 32);
    assert(memcmp(plain, key, 32) == 0);

    // sel=9 (aks_unlock_device, macOS 27.3 ABI: handle, user pointer, length, is-ACM flag; no structure input).
    auto unlockScalars = [&](int64_t bag, const void *p, uint64_t n, uint64_t isAcm) {
        uint64_t in[4] = {static_cast<uint64_t>(bag), reinterpret_cast<uintptr_t>(p), n, isAcm};
        IOExternalMethodArguments a{in, 4, nullptr, 0, nullptr, 0};
        return c->externalMethod(9, &a);
    };
    auto expectState = [&](bool wantLocked, uint32_t wantFails) {
        native_aks_query_keybag_state(&hasPw, &locked, &fails, &blocked);
        assert(hasPw && locked == wantLocked && fails == wantFails);
    };
    const int64_t unlockBags[] = {-3, -501};
    for (int64_t bag : unlockBags) {
        assert(c->externalMethod(8, &lk) == kIOReturnSuccess);
        assert(unlockScalars(bag, nullptr, 0, 0) == (IOReturn)0xe00002e2);
        expectState(true, 0);
        assert(unlockScalars(bag, "nope", 4, 0) == (IOReturn)0xe00002ce);
        expectState(true, 1);
        assert(unlockScalars(bag, pw, sizeof pw - 1, 0) == kIOReturnSuccess);
        expectState(false, 0);
    }
    // Unreadable, malformed and ACM-handle inputs are not passcode guesses: still locked, no failure recorded.
    assert(c->externalMethod(8, &lk) == kIOReturnSuccess);
    test_set_fail_copyin(true);
    assert(unlockScalars(-3, pw, sizeof pw - 1, 0) == kIOReturnBadArgument);
    test_set_fail_copyin(false);
    assert(unlockScalars(-3, nullptr, sizeof pw - 1, 0) == kIOReturnBadArgument);
    assert(unlockScalars(-3, pw, 257, 0) == kIOReturnBadArgument);
    assert(unlockScalars(-3, pw, static_cast<uint64_t>(int64_t{-1}), 0) == kIOReturnBadArgument);
    const uint8_t acmHandle[16] = {1, 2, 3};
    assert(unlockScalars(-3, acmHandle, sizeof acmHandle, 1) == (IOReturn)0xe00002c7);
    expectState(true, 0);
    assert(unlockScalars(-3, pw, sizeof pw - 1, 0) == kIOReturnSuccess);

    // Verify passcode hook + sel=42 (macOS 27.3 ABI: 5 scalar inputs, packed user buffer in in[2]/in[3]).
    assert(native_aks_verify_passcode_kernel(pw, sizeof pw - 1) == 0);
    assert(native_aks_verify_passcode_kernel(reinterpret_cast<const uint8_t *>("nope"), 4) == (int32_t)0xe00002ce);
    uint8_t packedOk[256] = {}, packedBad[256] = {};
    size_t packedOkLen = packVerifyItem(packedOk, pw, sizeof pw - 1);
    size_t packedBadLen = packVerifyItem(packedBad, "nope", 4);
    uint64_t vpInOk[5] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0,
                          reinterpret_cast<uintptr_t>(packedOk), packedOkLen, 0};
    IOExternalMethodArguments vpOk{vpInOk, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpOk) == kIOReturnSuccess);
    uint64_t vpInBad[5] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0,
                           reinterpret_cast<uintptr_t>(packedBad), packedBadLen, 0};
    IOExternalMethodArguments vpBad{vpInBad, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpBad) == (IOReturn)0xe00002ce);
    // An ACM handle (in[4] != 0) is not a passcode guess: no failure is recorded.
    native_aks_query_keybag_state(&hasPw, &locked, &fails, &blocked);
    const uint32_t failsBeforeAcm = fails;
    uint8_t packedAcm[256] = {};
    size_t packedAcmLen = packVerifyItem(packedAcm, acmHandle, sizeof acmHandle);
    uint64_t vpInAcm[5] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0,
                           reinterpret_cast<uintptr_t>(packedAcm), packedAcmLen, 1};
    IOExternalMethodArguments vpAcm{vpInAcm, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpAcm) == (IOReturn)0xe00002c7);
    native_aks_query_keybag_state(&hasPw, &locked, &fails, &blocked);
    assert(fails == failsBeforeAcm);
    // MKBVerifyACMPasswordWithContext sets in[4]; item 0 is still the typed passcode (item 1 holds ACM data).
    uint64_t vpAcmOkIn[5] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0,
                             reinterpret_cast<uintptr_t>(packedOk), packedOkLen, 1};
    IOExternalMethodArguments vpAcmOk{vpAcmOkIn, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpAcmOk) == kIOReturnSuccess);
    native_aks_query_keybag_state(&hasPw, &locked, &fails, &blocked);
    const uint32_t failsAfterAcmOk = fails;
    uint64_t vpAcmBadIn[5] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0,
                              reinterpret_cast<uintptr_t>(packedBad), packedBadLen, 1};
    IOExternalMethodArguments vpAcmBad{vpAcmBadIn, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpAcmBad) == (IOReturn)0xe00002c7);
    native_aks_query_keybag_state(&hasPw, &locked, &fails, &blocked);
    assert(fails == failsAfterAcmOk);
    // The password sheet's LACSecureData can carry a C string plus NUL/padding; selector 42 truncates at its first NUL.
    uint8_t pwNul[sizeof pw + 3] = {};
    memcpy(pwNul, pw, sizeof pw);
    pwNul[sizeof pw] = 0xaa; pwNul[sizeof pw + 1] = 0xbb; pwNul[sizeof pw + 2] = 0xcc;
    uint8_t packedNul[256] = {};
    const size_t packedNulLen = packVerifyItem(packedNul, pwNul, sizeof pwNul);
    uint64_t vpNulIn[5] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0,
                           reinterpret_cast<uintptr_t>(packedNul), packedNulLen, 1};
    IOExternalMethodArguments vpNul{vpNulIn, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpNul) == kIOReturnSuccess);
    // Malformed / copyin failure / per-user checks on sel=42.
    test_set_fail_copyin(true);
    assert(c->externalMethod(42, &vpOk) == kIOReturnBadArgument);
    test_set_fail_copyin(false);
    uint64_t vpTrunc[5] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0,
                           reinterpret_cast<uintptr_t>(packedOk), 6, 0};
    IOExternalMethodArguments vpTruncArgs{vpTrunc, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpTruncArgs) == kIOReturnBadArgument);
    uint64_t vpUserIn[5] = {static_cast<uint64_t>(static_cast<int64_t>(-501)), 0,
                            reinterpret_cast<uintptr_t>(packedOk), packedOkLen, 0};
    IOExternalMethodArguments vpUser{vpUserIn, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpUser) == (IOReturn)0xe00002f0);

    // sel=15 (aks_change_secret, macOS 27.3 ABI: 12 scalar inputs, 1 scalar output).
    const uint8_t pw2[] = "MacOS-Pass-New-27";
    uint64_t csOut[1] = {99};
    uint64_t csBadOld[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>("wrong"), 5,
                             reinterpret_cast<uintptr_t>(pw2), sizeof pw2 - 1, 0, 0, 0, 0, 0};
    IOExternalMethodArguments csBad{csBadOld, 12, csOut, 1, nullptr, 0};
    native_aks_query_keybag_state(&hasPw, &locked, &fails, &blocked);
    const uint32_t failsBeforeChange = fails;
    // securityd calls it for a user's keychain, but nothing in the call names the user: once users have entries it must not move the
    // device passcode to one user's new password, nor charge anyone for a guess.
    assert(c->externalMethod(15, &csBad) == (IOReturn)0xe00002c7 && csBad.scalarOutputCount == 0);
    // Reject non-zero KEK length.
    uint64_t csKek[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(pw), sizeof pw - 1,
                          reinterpret_cast<uintptr_t>(pw2), sizeof pw2 - 1, 0x1000, 32, 0, 0, 0};
    IOExternalMethodArguments csKekArgs{csKek, 12, csOut, 1, nullptr, 0};
    assert(c->externalMethod(15, &csKekArgs) == (IOReturn)0xe00002c7);
    // Real passcode change via sel=15 (Argon2id!).
    uint64_t csOk[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(pw), sizeof pw - 1,
                         reinterpret_cast<uintptr_t>(pw2), sizeof pw2 - 1, 0, 0, 0, 0, 0};
    IOExternalMethodArguments csOkArgs{csOk, 12, csOut, 1, nullptr, 0};
    const std::string slotsWithUsers(reinterpret_cast<const char *>(test_get_slot(0)), 4096), otherSlot(reinterpret_cast<const char *>(test_get_slot(1)), 4096);
    assert(c->externalMethod(15, &csOkArgs) == (IOReturn)0xe00002c7 && csOkArgs.scalarOutputCount == 0);
    assert(!memcmp(slotsWithUsers.data(), test_get_slot(0), 4096) && !memcmp(otherSlot.data(), test_get_slot(1), 4096));
    expectState(false, failsBeforeChange);
    // Not while the version 1 slot from before user 501 got an entry still opens with the present passcode: that takes a restart.
    auto setDevice = [&] { return native_aks_set_passcode_kernel(pw, sizeof pw - 1, pw2, sizeof pw2 - 1, unixnu::aks_keybag::kKdfArgon2id); };
    assert(setDevice() == (int32_t)0xe00002d8);
    assert(native_aks_user_passcode_kernel(1, 501, pw, sizeof pw - 1, 501, pw2, sizeof pw2 - 1) == (int32_t)0xe00002d8);
    assert(native_aks_keybag_load_slots(test_get_slot(0), test_get_slot(1)) == 0);
    assert(unlockScalars(-501, pw, sizeof pw - 1, 0) == kIOReturnSuccess);
    assert(setDevice() == 0);
    uint8_t packedNew[256] = {};
    size_t packedNewLen = packVerifyItem(packedNew, pw2, sizeof pw2 - 1);
    uint64_t vpInNew[5] = {static_cast<uint64_t>(static_cast<int64_t>(-3)), 0,
                           reinterpret_cast<uintptr_t>(packedNew), packedNewLen, 0};
    IOExternalMethodArguments vpNew{vpInNew, 5, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(42, &vpNew) == kIOReturnSuccess);
    assert(c->externalMethod(42, &vpOk) == (IOReturn)0xe00002ce);

    // Ownership enrollment via sel=84 (sub_op=16) flips sub_op=17 to success + DER 30 03 04 01 01; unknown sub-op unsupported.
    uint8_t fvGrantInBuf[8] = {0x30, 0x06, 0x04, 0x04, 1, 2, 3, 4};
    uint64_t fvGrantIn[4] = {16, 0, reinterpret_cast<uintptr_t>(fvGrantInBuf), sizeof fvGrantInBuf};
    fv.structureOutputSize = sizeof fvDer;
    IOExternalMethodArguments fvGrant{fvGrantIn, 4, nullptr, 0, fvDer, sizeof fvDer};
    assert(c->externalMethod(84, &fvGrant) == kIOReturnSuccess);
    assert(fvGrant.structureOutputSize == 5 && fvDer[0] == 0x30 && fvDer[1] == 0x03 &&
           fvDer[2] == 0x04 && fvDer[3] == 0x01 && fvDer[4] == 0x01);
    fv.structureOutputSize = sizeof fvDer;
    assert(c->externalMethod(84, &fv) == kIOReturnSuccess);
    assert(fv.structureOutputSize == 5 && fvDer[0] == 0x30 && fvDer[1] == 0x03 &&
           fvDer[2] == 0x04 && fvDer[3] == 0x01 && fvDer[4] == 0x01);
    uint64_t fvDelIn[4] = {11, 0, 0, 0};
    IOExternalMethodArguments fvDel{fvDelIn, 4, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(84, &fvDel) == kIOReturnSuccess);
    uint64_t fvBadIn[4] = {18, 0, 0, 0};
    IOExternalMethodArguments fvBad{fvBadIn, 4, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(84, &fvBad) == (IOReturn)0xe00002c7);

    // sel=3 (aks_save_bag) & sel=6 (aks_load_bag) round-trip + corrupt rejection.
    uint8_t savedBag[4096] = {};
    IOExternalMethodArguments sb{devBag, 1, nullptr, 0, savedBag, sizeof savedBag};
    assert(c->externalMethod(3, &sb) == kIOReturnSuccess && sb.structureOutputSize == 4096);
    uint64_t lbOut[1] = {99};
    IOExternalMethodArguments lb{nullptr, 0, lbOut, 1, nullptr, 0, nullptr, 0, savedBag, sizeof savedBag};
    assert(c->externalMethod(6, &lb) == kIOReturnSuccess && lbOut[0] == 0);
    savedBag[100] ^= 0x55;
    IOExternalMethodArguments lbBad{nullptr, 0, lbOut, 1, nullptr, 0, nullptr, 0, savedBag, sizeof savedBag};
    assert(c->externalMethod(6, &lbBad) == (IOReturn)0xe00002e2);

    // sel=34 (aks_stash_create) reports 1 when unlocked, 0 when locked via sel=84 sub_op=25.
    uint64_t stIn[2] = {0, 0}, stOut[1] = {99};
    IOExternalMethodArguments st{stIn, 2, stOut, 1, nullptr, 0};
    assert(c->externalMethod(34, &st) == kIOReturnSuccess && stOut[0] == 1);
    uint64_t fvLockIn[4] = {25, 0, 0, 0};
    IOExternalMethodArguments fvLock{fvLockIn, 4, nullptr, 0, nullptr, 0};
    assert(c->externalMethod(84, &fvLock) == kIOReturnSuccess);
    assert(c->externalMethod(34, &st) == kIOReturnSuccess && stOut[0] == 0);
    // Unlock again for subsequent checks.
    IOExternalMethodArguments ulNew{devBag, 1, nullptr, 0, nullptr, 0, nullptr, 0, pw2, sizeof pw2 - 1};
    assert(c->externalMethod(9, &ulNew) == kIOReturnSuccess);

    // sel=74 (aks_fv_new_access_token), sel=76 (aks_fv_new_verifier), sel=78 (aks_fv_get_size).
    uint8_t tokDer[128] = {};
    uint64_t tokIn[2] = {0, 0};
    IOExternalMethodArguments tokArgs{tokIn, 2, nullptr, 0, tokDer, sizeof tokDer};
    assert(c->externalMethod(74, &tokArgs) == kIOReturnSuccess);
    assert(tokArgs.structureOutputSize == 80 && tokDer[0] == 0x30 && tokDer[1] == 78 &&
           tokDer[2] == 0x04 && tokDer[3] == 68 &&
           tokDer[72] == 0x04 && tokDer[73] == 0x00 &&
           tokDer[74] == 0x04 && tokDer[75] == 0x04 &&
           tokDer[76] == 0 && tokDer[77] == 0 && tokDer[78] == 0 && tokDer[79] == 0);
    uint8_t verDer[128] = {};
    uint64_t verIn[3] = {0, 0, 0};
    IOExternalMethodArguments verArgs{verIn, 3, nullptr, 0, verDer, sizeof verDer};
    assert(c->externalMethod(76, &verArgs) == kIOReturnSuccess);
    assert(verArgs.structureOutputSize == 72 && verDer[0] == 0x30 && verDer[1] == 70 &&
           verDer[2] == 0x04 && verDer[3] == 68);
    uint64_t vsIn[1] = {0}, vsOut[1] = {0};
    IOExternalMethodArguments vsArgs{vsIn, 1, vsOut, 1, nullptr, 0};
    assert(c->externalMethod(78, &vsArgs) == kIOReturnSuccess && vsOut[0] == 68);

    // sel=84 sub_op=26 (aks_fv_sidp_status) and sel=85 (aks_fv_get_blob_state, 13 DER keys).
    uint64_t sidpIn[4] = {26, 0, 0, 0};
    fv.structureOutputSize = sizeof fvDer;
    IOExternalMethodArguments sidpArgs{sidpIn, 4, nullptr, 0, fvDer, sizeof fvDer};
    assert(c->externalMethod(84, &sidpArgs) == kIOReturnSuccess);
    assert(sidpArgs.structureOutputSize == 9 &&
           fvDer[0] == 0x30 && fvDer[1] == 0x07 && fvDer[2] == 0x04 && fvDer[3] == 0x05 &&
           fvDer[4] == 0x30 && fvDer[5] == 0x03 && fvDer[6] == 0x04 && fvDer[7] == 0x01 && fvDer[8] == 0x00);
    uint8_t bsDer[256] = {};
    IOExternalMethodArguments bsArgs{nullptr, 0, nullptr, 0, bsDer, sizeof bsDer, nullptr, 0, verDer, verArgs.structureOutputSize};
    assert(c->externalMethod(85, &bsArgs) == kIOReturnSuccess && bsArgs.structureOutputSize > 80 && bsDer[0] == 0x31);
    auto hasBsKey = [&](const char *k) {
        size_t kl = strlen(k);
        for (size_t i = 0; i + kl <= bsArgs.structureOutputSize; ++i) {
            if (memcmp(bsDer + i, k, kl) == 0) return true;
        }
        return false;
    };
    assert(hasBsKey("kt") && hasBsKey("kid") && hasBsKey("id") && hasBsKey("sfa") && hasBsKey("sb") && hasBsKey("vgsg"));

    // sel=57 (remote peer get state), sel=88 & sel=105 (iOS 26/27 change-secret epilogue), 94, 107.
    IOExternalMethodArguments emptyArgs{nullptr, 0, nullptr, 0, nullptr, 0};
    uint64_t rpOut[1] = {99};
    IOExternalMethodArguments rpArgs{nullptr, 0, rpOut, 1, nullptr, 0};
    assert(c->externalMethod(57, &rpArgs) == kIOReturnNotReady && rpArgs.scalarOutputCount == 0);
    assert(c->externalMethod(88, &emptyArgs) == kIOReturnSuccess);
    assert(c->externalMethod(105, &emptyArgs) == kIOReturnSuccess);
    assert(c->externalMethod(94, &emptyArgs) == kIOReturnSuccess);
    uint64_t seOut[1] = {99};
    IOExternalMethodArguments seArgs{nullptr, 0, seOut, 1, nullptr, 0};
    assert(c->externalMethod(107, &seArgs) == kIOReturnSuccess && seOut[0] == 0);

    // sel=139 & sel=142 (_aks_get_internal_state) emit full DER SET containing uuuid, slpu, slma.
    uint8_t ist[384] = {};
    IOExternalMethodArguments istArgs{devBag, 1, nullptr, 0, ist, sizeof ist};
    assert(c->externalMethod(142, &istArgs) == kIOReturnSuccess && istArgs.structureOutputSize > 100 && ist[0] == 0x31);
    auto hasKey = [&](const char *k) {
        size_t kl = strlen(k);
        for (size_t i = 0; i + kl <= istArgs.structureOutputSize; ++i) {
            if (memcmp(ist + i, k, kl) == 0) return true;
        }
        return false;
    };
    assert(hasKey("ss") && hasKey("sls") && hasKey("sfa") && hasKey("sb") && hasKey("uuuid") && hasKey("slpu") && hasKey("slma"));
    IOExternalMethodArguments memArgs{devBag, 1, nullptr, 0, ist, sizeof ist};
    assert(c->externalMethod(139, &memArgs) == kIOReturnSuccess && memArgs.structureOutputSize == istArgs.structureOutputSize);

    // sel=7 reports unlocked-since-boot (4).
    uint64_t lsOut[1] = {0};
    IOExternalMethodArguments ls{devBag, 1, lsOut, 1, nullptr, 0};
    assert(c->externalMethod(7, &ls) == kIOReturnSuccess && lsOut[0] == 4);

    // First login of another user on 27.3: applekeystored tries to set the device passcode as if there were none, then unlocks for
    // that user. The first call must not touch anything, nor count as a guess.
    const uint8_t pw3[] = "Second-User-27";
    uint8_t slotsBefore[2][4096];
    auto keepSlots = [&] { memcpy(slotsBefore[0], test_get_slot(0), 4096); memcpy(slotsBefore[1], test_get_slot(1), 4096); };
    auto slotsSame = [&] { return !memcmp(slotsBefore[0], test_get_slot(0), 4096) && !memcmp(slotsBefore[1], test_get_slot(1), 4096); };
    keepSlots();
    uint64_t csFirst[12] = {0, 0, 0xff, 0, 0, reinterpret_cast<uintptr_t>(pw3), sizeof pw3 - 1, 0, 0, 0, 0, 0};
    for (int i = 0; i < 6; ++i) {
        IOExternalMethodArguments csFirstArgs{csFirst, 12, csOut, 1, nullptr, 0};
        assert(c->externalMethod(15, &csFirstArgs) == (IOReturn)0xe00002ce && csFirstArgs.scalarOutputCount == 0);
    }
    assert(slotsSame());
    expectState(false, 0);

    // The user comes from the handle, or from the caller for a session handle. -501 took over the device passcode (pw) above.
    using unixnu::aks_keybag::kUidShared;
    assert(unlockScalars(-501, pw2, sizeof pw2 - 1, 0) == (IOReturn)0xe00002ce);
    assert(unlockScalars(-501, pw, sizeof pw - 1, 0) == kIOReturnSuccess);
    test_set_caller_uid(501);
    assert(unlockScalars(-3, pw2, sizeof pw2 - 1, 0) == (IOReturn)0xe00002ce);
    assert(unlockScalars(-3, pw, sizeof pw - 1, 0) == kIOReturnSuccess);
    test_set_caller_uid(0);
    assert(unlockScalars(-3, pw2, sizeof pw2 - 1, 0) == kIOReturnSuccess);

    // A user of their own, added and changed through the board's root-only entry.
    auto userOp = [&](uint32_t op, uint32_t authUid, const uint8_t *auth, size_t authLen, uint32_t uid, const uint8_t *next, size_t nextLen) {
        return static_cast<IOReturn>(native_aks_user_passcode_kernel(op, authUid, auth, authLen, uid, next, nextLen));
    };
    assert(userOp(9, 501, pw, sizeof pw - 1, 502, pw3, sizeof pw3 - 1) == kIOReturnBadArgument);
    for (uint32_t uid : {0u, 1u, 500u}) assert(userOp(2, uid, pw, sizeof pw - 1, 0, nullptr, 0) == kIOReturnBadArgument);
    assert(userOp(1, 501, pw, sizeof pw - 1, 502, pw3, 0) == kIOReturnBadArgument);
    g_perUserEnabled = 0;   // iPadOS knows no users
    assert(userOp(2, 501, pw, sizeof pw - 1, 0, nullptr, 0) == (IOReturn)0xe00002c7);
    g_perUserEnabled = -1;
    assert(userOp(1, 501, nullptr, 0, 502, pw3, sizeof pw3 - 1) == kIOReturnBadArgument);
    assert(userOp(1, 501, pw3, sizeof pw3 - 1, 502, pw3, sizeof pw3 - 1) == (IOReturn)0xe00002ce);
    assert(userOp(1, 501, pw, sizeof pw - 1, 502, pw3, sizeof pw3 - 1) == kIOReturnSuccess);
    assert(unlockScalars(-502, pw, sizeof pw - 1, 0) == (IOReturn)0xe00002ce);
    assert(unlockScalars(-502, pw3, sizeof pw3 - 1, 0) == kIOReturnSuccess);
    assert(native_aks_keybag_load_slots(test_get_slot(0), test_get_slot(1)) == 0);
    assert(unlockScalars(-501, pw, sizeof pw - 1, 0) == kIOReturnSuccess);
    assert(userOp(1, 501, pw, sizeof pw - 1, 501, pw2, sizeof pw2 - 1) == kIOReturnSuccess);
    assert(userOp(2, 501, pw2, sizeof pw2 - 1, 501, nullptr, 0) == kIOReturnSuccess);
    assert(unlockScalars(-501, pw, sizeof pw - 1, 0) == (IOReturn)0xe00002ce);
    assert(unlockScalars(-501, pw2, sizeof pw2 - 1, 0) == kIOReturnSuccess);
    // Session handle -3 from a user process is a device lock: it must clear every entry so native_aks_query_keybag_state reports locked.
    {
        bool kbHas = false, kbLocked = false;
        uint32_t kbFails = 0, kbBlocked = 0;
        native_aks_query_keybag_state(&kbHas, &kbLocked, &kbFails, &kbBlocked);
        assert(kbHas && !kbLocked);
        test_set_caller_uid(501);
        uint64_t sessBag[1] = {static_cast<uint64_t>(static_cast<int64_t>(-3))};
        IOExternalMethodArguments sessLock{sessBag, 1, nullptr, 0, nullptr, 0};
        assert(c->externalMethod(8, &sessLock) == kIOReturnSuccess);
        native_aks_query_keybag_state(&kbHas, &kbLocked, &kbFails, &kbBlocked);
        assert(kbLocked);
        assert(native_aks_keybag_locked_fast() == 1);
        test_set_caller_uid(0);
        assert(unlockScalars(-501, pw2, sizeof pw2 - 1, 0) == kIOReturnSuccess);
        assert(native_aks_keybag_locked_fast() == 0);
    }
    uint32_t uids[16] = {}, pendingMask = 99;
    bool keeps = true;
    assert(native_aks_list_passcode_users_kernel(uids, 16, &pendingMask, &keeps) == 3 && pendingMask == 0 && !keeps);
    const uint32_t wantUids[] = {kUidShared, 501, 502};
    for (uint32_t want : wantUids) assert(uids[0] == want || uids[1] == want || uids[2] == want);

    // Per-user state semantics with the macOS NotFound workaround disabled (aks-user-notfound=0).
    {
        const int64_t bag501 = -501, bag502 = -502, bagSession = -3, bagSysKeychain = -6;
        auto readState = [&](uint32_t sel, int64_t bag) {
            uint8_t out[256] = {};
            uint64_t in[1] = {static_cast<uint64_t>(bag)};
            IOExternalMethodArguments a{in, 1, nullptr, 0, out, sizeof out};
            assert(c->externalMethod(sel, &a) == kIOReturnSuccess);
            return std::string(reinterpret_cast<const char *>(out), a.structureOutputSize);
        };
        auto val = [](const std::string &s, const char *key) {
            return derInt(reinterpret_cast<const uint8_t *>(s.data()), s.size(), key);
        };
        auto lockStateSel = [&](int64_t bag) {
            uint64_t in[1] = {static_cast<uint64_t>(bag)}, out[1] = {0};
            IOExternalMethodArguments a{in, 1, out, 1, nullptr, 0};
            assert(c->externalMethod(7, &a) == kIOReturnSuccess && a.scalarOutputCount == 1);
            return out[0];
        };
        // Default macOS behaviour remains the NotFound workaround for per-user handles.
        assert(g_perUserMode == -1);
        {
            uint8_t out[256] = {};
            uint64_t in[1] = {static_cast<uint64_t>(bag501)};
            IOExternalMethodArguments a{in, 1, nullptr, 0, out, sizeof out};
            assert(c->externalMethod(17, &a) == (IOReturn)0xe00002f0);
            assert(c->externalMethod(35, &a) == (IOReturn)0xe00002f0);
            assert(c->externalMethod(31, &a) == (IOReturn)0xe00002f0);
        }
        g_perUserMode = 0;
        const std::string s501_17 = readState(17, bag501);
        const std::string s501_35 = readState(35, bag501);
        const std::string s502_17 = readState(17, bag502);
        const std::string s502_35 = readState(35, bag502);
        assert(val(s501_17, "sls") == 0 && val(s501_17, "ss") == 4 &&
               val(s501_17, "sfa") == 0 && val(s501_17, "sb") == 0);
        assert(val(s501_35, "sls") == 0 && val(s501_35, "ss") == 4);
        assert(val(s502_17, "sls") == 1 && val(s502_17, "ss") == 1 &&
               val(s502_17, "sfa") == 0 && val(s502_17, "sb") == 0);
        assert(val(s502_35, "sls") == 1 && val(s502_35, "ss") == 1);
        // -6 stays the device/system keychain handle even when the caller is a user.
        const std::string sys17 = readState(17, bagSysKeychain);
        assert(val(sys17, "sls") == 0 && val(sys17, "ss") == 4);
        assert(lockStateSel(bag501) == 4 && lockStateSel(bag502) == 1 && lockStateSel(bagSysKeychain) == 4);
        const std::string cfg501 = readState(31, bag501);
        const std::string cfg502 = readState(31, bag502);
        assert(cfg501.size() == 127 && cfg502.size() == 127 && cfg501 == cfg502);
        assert(val(cfg501, "gp") == 0 && val(cfg501, "cpg") == 0);
        const std::string int501 = readState(142, bag501);
        const std::string int502 = readState(142, bag502);
        assert(val(int501, "sls") == 0 && val(int501, "ss") == 4 && val(int501, "sfa") == 0);
        assert(val(int502, "sls") == 1 && val(int502, "ss") == 1 && val(int502, "sfa") == 0);
        const std::string mem502 = readState(139, bag502);
        assert(val(mem502, "sls") == 1 && val(mem502, "ss") == 1);
        // Session handle -3 follows the caller uid; from root it is device state.
        test_set_caller_uid(501);
        assert(readState(17, bagSession) == s501_17 && readState(35, bagSession) == s501_35);
        assert(readState(31, bagSession) == cfg501);
        assert(lockStateSel(bagSession) == 4);
        test_set_caller_uid(502);
        assert(readState(17, bagSession) == s502_17 && readState(35, bagSession) == s502_35);
        assert(lockStateSel(bagSession) == 1);
        test_set_caller_uid(0);
        assert(readState(17, bagSession) == sys17);
        assert(readState(31, bagSysKeychain) == cfg501);

        // Selector 15 on a per-user handle changes only that user's passcode.
        const uint8_t pwNew[] = "MacOS-User501-New";
        uint64_t csUser[12] = {static_cast<uint64_t>(bag501), 0, 0xff,
                               reinterpret_cast<uintptr_t>(pw2), sizeof pw2 - 1,
                               reinterpret_cast<uintptr_t>(pwNew), sizeof pwNew - 1, 0, 0, 0, 0, 0};
        IOExternalMethodArguments csUserArgs{csUser, 12, csOut, 1, nullptr, 0};
        assert(c->externalMethod(15, &csUserArgs) == kIOReturnSuccess && csUserArgs.scalarOutputCount == 1);
        assert(unlockScalars(-501, pw2, sizeof pw2 - 1, 0) == kIOReturnSuccess);
        assert(unlockScalars(-501, pwNew, sizeof pwNew - 1, 0) == kIOReturnSuccess);
        assert(unlockScalars(-501, pw2, sizeof pw2 - 1, 0) == (IOReturn)0xe00002ce);
        assert(unlockScalars(-501, pwNew, sizeof pwNew - 1, 0) == kIOReturnSuccess);
        uint8_t packedUserNew[64] = {};
        const size_t packedUserNewLen = packVerifyItem(packedUserNew, pwNew, sizeof pwNew - 1);
        uint64_t vpUserNewIn[5] = {static_cast<uint64_t>(bag501), 0,
                                   reinterpret_cast<uintptr_t>(packedUserNew), packedUserNewLen, 0};
        IOExternalMethodArguments vpUserNew{vpUserNewIn, 5, nullptr, 0, nullptr, 0};
        assert(c->externalMethod(42, &vpUserNew) == kIOReturnSuccess);
        uint64_t vpUserAcmIn[5] = {static_cast<uint64_t>(bag501), 0,
                                   reinterpret_cast<uintptr_t>(packedUserNew), packedUserNewLen, 1};
        IOExternalMethodArguments vpUserAcm{vpUserAcmIn, 5, nullptr, 0, nullptr, 0};
        assert(c->externalMethod(42, &vpUserAcm) == kIOReturnSuccess);

        // Unlocking then locking user 502 affects only 502; 501 and device state stay unlocked.
        assert(lockStateSel(bag502) == 1);
        assert(unlockScalars(-502, pw3, sizeof pw3 - 1, 0) == kIOReturnSuccess);
        assert(lockStateSel(bag502) == 4);
        {
            uint64_t in[1] = {static_cast<uint64_t>(bag502)};
            IOExternalMethodArguments a{in, 1, nullptr, 0, nullptr, 0};
            assert(c->externalMethod(8, &a) == kIOReturnSuccess);
        }
        assert(lockStateSel(bag502) == 5);
        assert(val(readState(17, bag502), "sls") == 1);
        assert(val(readState(17, bag501), "sls") == 0);
        assert(val(readState(17, bagSysKeychain), "sls") == 0);
        uint64_t empty502In[4] = {static_cast<uint64_t>(bag502), 0, 0, 0};
        IOExternalMethodArguments empty502{empty502In, 4, nullptr, 0, nullptr, 0};
        assert(c->externalMethod(9, &empty502) == (IOReturn)0xe00002e2);
        uint64_t empty501In[4] = {static_cast<uint64_t>(bag501), 0, 0, 0};
        IOExternalMethodArguments empty501{empty501In, 4, nullptr, 0, nullptr, 0};
        assert(c->externalMethod(9, &empty501) == kIOReturnSuccess);
        // Failures count against the user only; the right passcode clears and unlocks that user.
        assert(unlockScalars(-502, "bad", 3, 0) == (IOReturn)0xe00002ce);
        assert(val(readState(17, bag502), "sls") == 1 && val(readState(17, bag502), "sfa") == 1);
        assert(val(readState(17, bag501), "sfa") == 0 && val(readState(17, bag501), "sb") == 0);
        assert(unlockScalars(-502, pw3, sizeof pw3 - 1, 0) == kIOReturnSuccess);
        assert(val(readState(17, bag502), "sls") == 0 && val(readState(17, bag502), "sfa") == 0);
        // Five failures enter backoff for 502 only.
        {
            uint64_t in[1] = {static_cast<uint64_t>(bag502)};
            IOExternalMethodArguments a{in, 1, nullptr, 0, nullptr, 0};
            assert(c->externalMethod(8, &a) == kIOReturnSuccess);
        }
        for (int i = 0; i < 4; ++i) assert(unlockScalars(-502, "bad", 3, 0) == (IOReturn)0xe00002ce);
        assert(unlockScalars(-502, "bad", 3, 0) == (IOReturn)0xe007c008);
        assert(val(readState(35, bag502), "sfa") == 5 && val(readState(35, bag502), "sb") == 60);
        assert(val(readState(35, bag501), "sfa") == 0 && val(readState(35, bag501), "sb") == 0);
        assert(lockStateSel(bag501) == 4);

        // BioUnlocked (sls=7) is only exposed to LocalAuthentication's lastatus helper. Other callers keep
        // the macOS NotFound workaround so LocalAuthenticationRemoteService verifies the login password
        // through PAM instead of MKB (whose selector 42 verify is unsupported).
        g_perUserMode = -1;
        test_set_caller_is_lastatus(0);
        assert(native_aks_bio_unlocked() == (int)kIOReturnSuccess);
        {
            uint8_t out[256] = {};
            uint64_t in[1] = {static_cast<uint64_t>(bag501)};
            IOExternalMethodArguments a{in, 1, nullptr, 0, out, sizeof out};
            assert(c->externalMethod(17, &a) == (IOReturn)0xe00002f0);
            assert(c->externalMethod(35, &a) == (IOReturn)0xe00002f0);
        }
        test_set_caller_is_lastatus(1);
        {
            const std::string bio17 = readState(17, bag501);
            const std::string bio35 = readState(35, bag501);
            assert(val(bio17, "sls") == 7 && (val(bio17, "ss") & 0x10) != 0);
            assert(val(bio35, "sls") == 7 && (val(bio35, "ss") & 0x10) != 0);
        }
        // Device handles keep their existing BioUnlocked reporting for every caller.
        test_set_caller_is_lastatus(0);
        assert(val(readState(35, bagSysKeychain), "sls") == 7);
        // Locking and a passcode unlock clear the token and restore normal per-user state.
        {
            uint64_t in[1] = {0};
            IOExternalMethodArguments a{in, 1, nullptr, 0, nullptr, 0};
            assert(c->externalMethod(8, &a) == kIOReturnSuccess);
        }
        assert(unlockScalars(-501, pwNew, sizeof pwNew - 1, 0) == kIOReturnSuccess);
        assert(lockStateSel(bag501) == 4);
        g_perUserMode = -1;
        {
            uint8_t out[256] = {};
            uint64_t in[1] = {static_cast<uint64_t>(bag501)};
            IOExternalMethodArguments a{in, 1, nullptr, 0, out, sizeof out};
            assert(c->externalMethod(17, &a) == (IOReturn)0xe00002f0);
        }
    }

    // The device passcode cannot be taken away while users have their own.
    uint64_t csEarly[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(pw2), sizeof pw2 - 1, 0, 0, 0, 0, 0, 0, 0};
    IOExternalMethodArguments csEarlyArgs{csEarly, 12, csOut, 1, nullptr, 0};
    assert(c->externalMethod(15, &csEarlyArgs) == (IOReturn)0xe00002c7);
    for (uint32_t uid = 501; uid <= 502; ++uid) assert(userOp(3, kUidShared, pw2, sizeof pw2 - 1, uid, nullptr, 0) == kIOReturnSuccess);

    // Without users sel=15 is the way to change the passcode.
    for (const bool back : {false, true}) {
        const uint8_t *from = back ? pw : pw2, *to = back ? pw2 : pw;
        const size_t fromLen = back ? sizeof pw - 1 : sizeof pw2 - 1, toLen = back ? sizeof pw2 - 1 : sizeof pw - 1;
        uint64_t in[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>("wrong"), 5, reinterpret_cast<uintptr_t>(to), toLen, 0, 0, 0, 0, 0};
        IOExternalMethodArguments wrong{in, 12, csOut, 1, nullptr, 0};
        assert(c->externalMethod(15, &wrong) == (IOReturn)0xe00002ce && wrong.scalarOutputCount == 0);
        in[3] = reinterpret_cast<uintptr_t>(from); in[4] = fromLen;
        csOut[0] = 99;
        IOExternalMethodArguments change{in, 12, csOut, 1, nullptr, 0};
        assert(c->externalMethod(15, &change) == kIOReturnSuccess && change.scalarOutputCount == 1 && csOut[0] == 0);
        assert(unlockScalars(-3, from, fromLen, 0) == (IOReturn)0xe00002ce && unlockScalars(-3, to, toLen, 0) == kIOReturnSuccess);
    }

    // Remove passcode via sel=15 (new_len == 0) -> sel=42 returns NotFound and legacy blob still unwraps.
    uint64_t csRem[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(pw2), sizeof pw2 - 1,
                          0, 0, 0, 0, 0, 0, 0};
    IOExternalMethodArguments csRemArgs{csRem, 12, csOut, 1, nullptr, 0};
    assert(c->externalMethod(15, &csRemArgs) == kIOReturnSuccess && csRemArgs.scalarOutputCount == 1);
    assert(c->externalMethod(42, &vpNew) == (IOReturn)0xe00002f0);
    IOExternalMethodArguments uLegAfter{wIn, 2, nullptr, 0, plain, sizeof plain, nullptr, 0, legacyBlob, wLeg.structureOutputSize};
    assert(c->externalMethod(11, &uLegAfter) == kIOReturnSuccess && uLegAfter.structureOutputSize == 32);

    assert(c->clientClose() == kIOReturnSuccess);
    c->release();
    delete dev;
    puts("PASS: NativeKeyStoreEvents keybag integration (legacy, UXKW, sel 3/6/7/8/9/15/34/42/76/78/84/88/94/107/139/142)");
    return 0;
}
''')

        # 1. Host ASan+UBSan crypto vectors + engine + policy suite
        flags = ["clang++", "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Wunused-const-variable", "-Werror",
                 "-DNATIVE_AKS_HOST_TEST=1", "-fsanitize=address,undefined",
                 "-I", str(work), "-I", str(ROOT)]
        subprocess.run([*flags, str(work / "test_vectors_and_engine.cpp"),
                        "-o", str(work / "test_vectors_and_engine")], check=True)
        subprocess.run([str(work / "test_vectors_and_engine")], check=True)

        # 2. Integration test with NativeKeyStoreEvents.cpp
        weak_flags = ["-Wl,-U,_native_aks_per_user_not_found", "-Wl,-U,_native_aks_per_user_enabled",
                      "-Wl,-U,_native_aks_soft_screen_lock",
                      "-Wl,-U,_native_aks_call_detail"]
        subprocess.run([*flags, "-DXNU_TARGET_OS_OSX=1", *weak_flags,
                        str(work / "test_integration.cpp"),
                        str(work / "callbacks_integration.cpp"),
                        "-o", str(work / "test_integration")], check=True)
        subprocess.run([str(work / "test_integration")], check=True)

        # 3. 8-thread TSan stress test on pure-integer crypto primitives
        (work / "test_tsan.cpp").write_text(r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>
#include "NativeKeyStoreCrypto.h"

namespace crypto = unixnu::aks_crypto;

int main() {
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([t]() {
            uint8_t kek[32], pt[32], wrapped[40], out[32], tag[32];
            memset(kek, 0x10 + t, sizeof kek);
            memset(pt, 0x20 + t, sizeof pt);
            uint8_t salt[16];
            memset(salt, 0x30 + t, sizeof salt);
            std::vector<uint8_t> scratch(crypto::argon2idScratchBytes(16));
            for (int i = 0; i < 8; ++i) {
                assert(crypto::aes256KeyWrap(kek, pt, 32, wrapped));
                assert(crypto::aes256KeyUnwrap(kek, wrapped, 40, out));
                assert(memcmp(out, pt, 32) == 0);
                assert(crypto::pbkdf2HmacSha256(pt, 32, salt, 16, 64, tag, 32));
                assert(crypto::argon2id(pt, 32, salt, 16, 1, 16, scratch.data(), scratch.size(), tag, 32));
            }
        });
    }
    for (auto &th : threads) th.join();
    puts("PASS: 8-thread TSan crypto stress test");
    return 0;
}
''')
        subprocess.run(["clang++", "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                        "-DNATIVE_AKS_HOST_TEST=1", "-fsanitize=thread", "-pthread",
                        "-I", str(ROOT), str(work / "test_tsan.cpp"),
                        "-o", str(work / "test_tsan")], check=True)
        subprocess.run([str(work / "test_tsan")], check=True)

        # 3. ARM64 freestanding pure-integer check (zero FP/NEON instructions!)
        llvm_objdump = Path("/opt/homebrew/opt/llvm/bin/llvm-objdump")
        if llvm_objdump.exists():
            (work / "check_nofp.cpp").write_text(r'''
#include "NativeKeyStoreCrypto.h"
#include "NativeKeyStoreKeybag.h"
#include "NativeKeyStorePasscodePolicy.h"
extern "C" void keep_refs() {
    uint8_t k[32] = {}, pt[32] = {}, out[40] = {};
    unixnu::aks_crypto::aes256KeyWrap(k, pt, 32, out);
    unixnu::aks_crypto::sha256(pt, 32, out);
    unixnu::aks_crypto::blake2b(pt, 32, out, 32);
    unixnu::aks_keybag::KeybagEngine e;
    (void)e.lockState();
    unixnu::aks_policy::PasscodePolicyEngine p;
    (void)p.stats();
}
''')
            obj = work / "check_nofp.o"
            subprocess.run(["clang++", "-target", "arm64-apple-darwin", "-std=c++17", "-O2",
                            "-ffreestanding", "-nostdinc++", "-fno-exceptions", "-fno-rtti",
                            "-mgeneral-regs-only", "-Wall", "-Wextra", "-Werror",
                            "-I", str(ROOT), "-c", str(work / "check_nofp.cpp"), "-o", str(obj)], check=True)
            dis = subprocess.check_output([str(llvm_objdump), "-d", str(obj)], text=True)
            bad = re.findall(r"\b(fadd|fsub|fmul|fdiv|fmov|fcmp|ld1|st1|fmla|fcvt)\b|\bq[0-9]+\b|\bv[0-9]+\b", dis)
            assert not bad, f"Unexpected FP/NEON instructions: {bad[:10]}"
            print("PASS: arm64 freestanding -nostdinc++ -mgeneral-regs-only (zero FP/NEON instructions)")


if __name__ == "__main__":
    main()
