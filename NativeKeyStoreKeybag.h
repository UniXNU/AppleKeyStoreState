// SPDX-License-Identifier: BSD-2-Clause-Patent
// Clean-room non-encrypting passcode and RFC 3394 keychain keybag engine for AppleKeyStoreState.
//
// Shared single-source-of-truth between the XNU kernel driver (NativeKeyStoreEvents.cpp) and
// host unit tests. Pure-integer freestanding C++17 (no STL, no exceptions, no FP/NEON).
//
// Design properties:
//   - No filesystem encryption: protects per-class keychain keys without locking /private/var.
//   - Dual-slot 4 KiB persistence with monotonic generation and SHA-256 integrity digest;
//     torn single-slot writes roll back to the intact previous slot; dual corruption fails closed.
//   - Lossless passwordless default (sls=3, ss=6 in keybag mode); legacy wrap/unwrap blobs remain
//     readable even after a passcode is enabled.
//   - Lock-free KDF preparation (Argon2id v1.3 primary, PBKDF2-HMAC-SHA-256 fallback) so locks
//     are never held during slow key derivation.
//   - One passcode for the device, or one per user (slot version 2): every entry wraps the same master key, so a change of one
//     user's passcode touches neither the other users nor any keychain item.
//   - Strict backoff schedule (1-4: 0s, 5: 60s, 6: 300s, 7-8: 900s, 9+: 3600s); never wipes data.
//   - Bag wrap/unwrap never returns 0xe007c008 (reserved strictly for passcode backoff).
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "NativeKeyStoreCrypto.h"

namespace unixnu::aks_keybag {

// IOReturn / MobileKeyBag / securityd status contract.
constexpr int32_t kStatusSuccess = 0;
constexpr int32_t kStatusError = static_cast<int32_t>(0xe00002bc);          // decode / integrity failure
constexpr int32_t kStatusNoMemory = static_cast<int32_t>(0xe00002bd);
constexpr int32_t kStatusNoSpace = static_cast<int32_t>(0xe00002bf);
constexpr int32_t kStatusBadArgument = static_cast<int32_t>(0xe00002c2);
constexpr int32_t kStatusUnsupported = static_cast<int32_t>(0xe00002c7);
constexpr int32_t kStatusWrongPasscode = static_cast<int32_t>(0xe00002ce);  // kIOReturnNotReadable
constexpr int32_t kStatusNotReady = static_cast<int32_t>(0xe00002d8);       // the version 1 slot is still kept
constexpr int32_t kStatusNotPermitted = static_cast<int32_t>(0xe00002e2);   // locked / dual-slot corrupt
constexpr int32_t kStatusNotFound = static_cast<int32_t>(0xe00002f0);       // missing class / no passcode
constexpr int32_t kStatusBlocked = static_cast<int32_t>(0xe007c008u);       // backoff active (passcode ops only)

// Device state flags ("ss" and selector 7) and lock state ("sls").
constexpr uint32_t kStateLocked = 0x1u;
constexpr uint32_t kStateNoPasscode = 0x2u;
constexpr uint32_t kStateUnlockedSinceBoot = 0x4u;

constexpr uint32_t kLockUnlocked = 0u;
constexpr uint32_t kLockLocked = 1u;
constexpr uint32_t kLockDisabled = 3u;  // no passcode set

// Protection classes (AppleKeyStore numeric class IDs mapped onto 5 internal slots).
enum ClassIndex : uint32_t {
    kIdxA = 0,  // Complete / WhenUnlocked (1, 6, 9) - unavailable while locked
    kIdxB = 1,  // CompleteUnlessOpen (2) - unwrap denied while locked
    kIdxC = 2,  // AfterFirstUnlock (3, 7, 10) - unlocked after first unlock since boot
    kIdxD = 3,  // Always (4, 5, 8, 11) - always unlocked once loaded
    kIdxP = 4,  // WhenPasscodeSetThisDeviceOnly (12) - requires passcode, locked when locked
    kNumClasses = 5,
};

// Keychain classes from keyclass_t; the "u" variants are ThisDeviceOnly.
constexpr uint32_t kKeyClassAk = 6u;
constexpr uint32_t kKeyClassCk = 7u;
constexpr uint32_t kKeyClassDk = 8u;
constexpr uint32_t kKeyClassAku = 9u;
constexpr uint32_t kKeyClassCku = 10u;
constexpr uint32_t kKeyClassDku = 11u;
constexpr uint32_t kKeyClassAkpu = 12u;

// Disk slot geometry (2 x 4 KiB = 8 KiB).
constexpr uint32_t kSlotMagic = 0x424b5855u;  // 'UXKB' LE
constexpr uint32_t kSlotVersion = 1u;       // one passcode for the device
constexpr uint32_t kSlotVersionUsers = 2u;  // a table of passcode entries
constexpr size_t kSlotSize = 4096u;
constexpr size_t kDualSlotBytes = kSlotSize * 2u;
constexpr uint32_t kSlotFlagHasPasscode = 0x1u;
constexpr uint32_t kSlotFlagHasOwnership = 0x2u;

// The device passcode of version 1. In version 2 it answers for the users who have no entry of their own.
constexpr uint32_t kUidShared = 0xffffffffu;
constexpr uint32_t kMaxEntries = 12u;
constexpr uint32_t kEntryUsed = 0x1u;
constexpr uint32_t kEntryPending = 0x2u;  // a new passcode whose first use retires the user's old one

// KDF identifiers stored in on-disk slot.
constexpr uint32_t kKdfNone = 0u;
constexpr uint32_t kKdfArgon2id = 1u;
constexpr uint32_t kKdfPbkdf2Sha256 = 2u;

constexpr uint32_t kDefaultPbkdf2Iterations = 100000u;
constexpr size_t kMaxPasscodeBytes = 256u;
constexpr size_t kKeyBytes = 32u;
constexpr size_t kWrappedKeyBytes = 40u;  // RFC 3394 over 32-byte key
constexpr size_t kSaltBytes = 32u;
constexpr size_t kVerifierBytes = 32u;

// Wrapped key envelope emitted by wrapKey() when keybag passcode mode is active.
constexpr uint32_t kWrapMagic = 0x574b5855u;  // 'UXKW' LE
constexpr uint8_t kWrapVersion = 2u;
constexpr uint8_t kWrapVersion1 = 1u;         // read only: wrapped with mapVersion1Class()
constexpr size_t kWrapHeaderBytes = 8u;       // magic(4) + ver(1) + class(1) + reserved(2)
constexpr size_t kWrapMaxPlainBytes = 256u;
constexpr size_t kWrapMaxBlobBytes = kWrapHeaderBytes + 8u + 8u + kWrapMaxPlainBytes;  // hdr + KW_IV + len_block(8) + max

// Sync policy classification for F_FULLFSYNC fallback.
enum class SyncPolicy {
    FullOk,
    FallbackFsync,
    Error,
};

inline SyncPolicy classifySyncError(int err) {
    if (err == 0) return SyncPolicy::FullOk;
    if (err == 22 /*EINVAL*/ || err == 25 /*ENOTTY*/ || err == 45 /*ENOTSUP*/) {
        return SyncPolicy::FallbackFsync;
    }
    return SyncPolicy::Error;
}

inline uint32_t backoffSecondsForFailures(uint32_t failures) {
    if (failures <= 4u) return 0u;
    if (failures == 5u) return 60u;
    if (failures == 6u) return 300u;
    if (failures <= 8u) return 900u;
    return 3600u;
}

inline bool mapProtectionClass(uint32_t rawClass, ClassIndex &outIdx) {
    switch (rawClass) {
    case 1u: case kKeyClassAk: case kKeyClassAku: outIdx = kIdxA; return true;
    case 2u: outIdx = kIdxB; return true;
    case 3u: case kKeyClassCk: case kKeyClassCku: outIdx = kIdxC; return true;
    case 4u: case 5u: case kKeyClassDk: case kKeyClassDku: outIdx = kIdxD; return true;
    case kKeyClassAkpu: outIdx = kIdxP; return true;
    default: return false;
    }
}

// Not migrated to the current table: a version 1 blob is only readable with the class key that wrapped it.
inline bool mapVersion1Class(uint32_t rawClass, ClassIndex &outIdx) {
    switch (rawClass) {
    case 7u: outIdx = kIdxB; return true;
    case 8u: outIdx = kIdxC; return true;
    case 9u: outIdx = kIdxD; return true;
    case kKeyClassCku: case kKeyClassDku: return false;
    default: return mapProtectionClass(rawClass, outIdx);
    }
}

struct KdfParams {
    uint32_t id = kKdfArgon2id;
    uint32_t passes = aks_crypto::kArgon2DefaultPasses;
    uint32_t memKiB = aks_crypto::kArgon2DefaultMemKiB;
    uint32_t pbkdf2Iters = kDefaultPbkdf2Iterations;
};

struct KeybagCallbacks {
    void *ctx = nullptr;
    bool (*randomBytes)(void *ctx, uint8_t *dst, size_t len) = nullptr;
    bool (*deviceKey)(void *ctx, uint8_t keyOut[32]) = nullptr;
    uint64_t (*nowSeconds)(void *ctx) = nullptr;
    void *(*allocScratch)(void *ctx, size_t bytes) = nullptr;
    void (*freeScratch)(void *ctx, void *ptr, size_t bytes) = nullptr;
    // Persists exactly kSlotSize bytes at byte offset (slotIndex * kSlotSize).
    // Must perform full durability barrier before returning true.
    bool (*writeSlot)(void *ctx, uint32_t slotIndex, const uint8_t slotData[kSlotSize]) = nullptr;
};

// Serialized 4 KiB slot layout (all integers little-endian; SHA-256 covers bytes [0..4063]).
struct SlotOffsets {
    static constexpr size_t kMagic = 0;
    static constexpr size_t kVersion = 4;
    static constexpr size_t kFlags = 8;
    static constexpr size_t kKdfId = 12;
    static constexpr size_t kGeneration = 16;
    static constexpr size_t kKdfPasses = 24;
    static constexpr size_t kKdfMemKiB = 28;
    static constexpr size_t kPbkdf2Iters = 32;
    static constexpr size_t kFailedAttempts = 36;
    // Bytes 40..47 are reserved (zero).
    static constexpr size_t kSalt = 48;            // 32 B
    static constexpr size_t kWrappedMaster = 80;   // 40 B
    static constexpr size_t kWrappedClass = 120;   // 5 * 40 = 200 B
    static constexpr size_t kOwnershipTag = 320;   // 32 B
    // Version 2 leaves bytes 24..119 (the passcode fields above) zero and holds kMaxEntries entries here.
    static constexpr size_t kEntries = 512;
    static constexpr size_t kEntryStride = 128;
    static constexpr size_t kEntryUid = 0;
    static constexpr size_t kEntryFlags = 4;
    static constexpr size_t kEntryKdfId = 8;
    static constexpr size_t kEntryKdfPasses = 12;
    static constexpr size_t kEntryKdfMemKiB = 16;
    static constexpr size_t kEntryPbkdf2Iters = 20;
    static constexpr size_t kEntryFailedAttempts = 24;
    static constexpr size_t kEntrySalt = 32;           // 32 B
    static constexpr size_t kEntryWrappedMaster = 64;  // 40 B
    static constexpr size_t kDigestOffset = kSlotSize - 32u;  // 4064..4095
};

struct PasscodeEntry {
    uint32_t uid = 0;
    uint32_t flags = 0;
    KdfParams kdf{kKdfNone, 0, 0, 0};
    uint32_t failedAttempts = 0;
    uint64_t blockedUntilSec = 0;  // uptime, not stored
    bool unlockedNow = false;      // runtime only: this entry's passcode opened its bag in this boot
    bool everUnlocked = false;     // runtime only: unlocked at least once since boot
    uint8_t salt[kSaltBytes] = {};
    uint8_t wrappedMaster[kWrappedKeyBytes] = {};
};

struct SlotImage {
    uint32_t flags = 0;
    uint64_t generation = 0;
    uint8_t wrappedMaster[kWrappedKeyBytes] = {};  // under the device key; unused once a passcode is set
    uint8_t wrappedClass[kNumClasses][kWrappedKeyBytes] = {};
    uint8_t ownershipTag[kVerifierBytes] = {};
    PasscodeEntry entries[kMaxEntries];

    PasscodeEntry *find(uint32_t uid, bool pending) {
        for (PasscodeEntry &e : entries) {
            if ((e.flags & kEntryUsed) && e.uid == uid && ((e.flags & kEntryPending) != 0u) == pending) return &e;
        }
        return nullptr;
    }
    const PasscodeEntry *find(uint32_t uid, bool pending) const { return const_cast<SlotImage *>(this)->find(uid, pending); }

    PasscodeEntry *add(uint32_t uid, bool pending) {
        for (PasscodeEntry &e : entries) {
            if (e.flags & kEntryUsed) continue;
            e = PasscodeEntry{};
            e.uid = uid;
            e.flags = kEntryUsed | (pending ? kEntryPending : 0u);
            return &e;
        }
        return nullptr;
    }

    // The last free entry is kept for a change of passcode, which every user must stay able to make.
    PasscodeEntry *addUser(uint32_t uid) {
        uint32_t unused = 0;
        for (const PasscodeEntry &e : entries) unused += (e.flags & kEntryUsed) ? 0u : 1u;
        return unused > 1u ? add(uid, false) : nullptr;
    }

    static void drop(PasscodeEntry *e) {
        if (e) aks_crypto::wipeMemory(e, sizeof *e);
    }

    // Only the device passcode, or none: version 1 holds that, and drivers without user passcodes can read it.
    bool perUser() const {
        for (const PasscodeEntry &e : entries) {
            if ((e.flags & kEntryUsed) && (e.uid != kUidShared || (e.flags & kEntryPending))) return true;
        }
        return false;
    }

    void clear() {
        aks_crypto::wipeMemory(this, sizeof *this);
    }

    void encode(uint8_t out[kSlotSize]) const {
        const bool users = perUser();
        const PasscodeEntry *device = find(kUidShared, false);
        memset(out, 0, kSlotSize);
        aks_crypto::storeLe32(out + SlotOffsets::kMagic, kSlotMagic);
        aks_crypto::storeLe32(out + SlotOffsets::kVersion, users ? kSlotVersionUsers : kSlotVersion);
        aks_crypto::storeLe32(out + SlotOffsets::kFlags, flags);
        aks_crypto::storeLe64(out + SlotOffsets::kGeneration, generation);
        memcpy(out + SlotOffsets::kWrappedClass, wrappedClass, sizeof wrappedClass);
        memcpy(out + SlotOffsets::kOwnershipTag, ownershipTag, kVerifierBytes);
        if (users) {
            for (uint32_t i = 0; i < kMaxEntries; ++i) {
                const PasscodeEntry &e = entries[i];
                uint8_t *at = out + SlotOffsets::kEntries + i * SlotOffsets::kEntryStride;
                if (!(e.flags & kEntryUsed)) continue;
                aks_crypto::storeLe32(at + SlotOffsets::kEntryUid, e.uid);
                aks_crypto::storeLe32(at + SlotOffsets::kEntryFlags, e.flags);
                aks_crypto::storeLe32(at + SlotOffsets::kEntryKdfId, e.kdf.id);
                aks_crypto::storeLe32(at + SlotOffsets::kEntryKdfPasses, e.kdf.passes);
                aks_crypto::storeLe32(at + SlotOffsets::kEntryKdfMemKiB, e.kdf.memKiB);
                aks_crypto::storeLe32(at + SlotOffsets::kEntryPbkdf2Iters, e.kdf.pbkdf2Iters);
                aks_crypto::storeLe32(at + SlotOffsets::kEntryFailedAttempts, e.failedAttempts);
                memcpy(at + SlotOffsets::kEntrySalt, e.salt, kSaltBytes);
                memcpy(at + SlotOffsets::kEntryWrappedMaster, e.wrappedMaster, kWrappedKeyBytes);
            }
        } else if (device) {
            aks_crypto::storeLe32(out + SlotOffsets::kKdfId, device->kdf.id);
            aks_crypto::storeLe32(out + SlotOffsets::kKdfPasses, device->kdf.passes);
            aks_crypto::storeLe32(out + SlotOffsets::kKdfMemKiB, device->kdf.memKiB);
            aks_crypto::storeLe32(out + SlotOffsets::kPbkdf2Iters, device->kdf.pbkdf2Iters);
            aks_crypto::storeLe32(out + SlotOffsets::kFailedAttempts, device->failedAttempts);
            memcpy(out + SlotOffsets::kSalt, device->salt, kSaltBytes);
            memcpy(out + SlotOffsets::kWrappedMaster, device->wrappedMaster, kWrappedKeyBytes);
        } else {
            memcpy(out + SlotOffsets::kWrappedMaster, wrappedMaster, kWrappedKeyBytes);
        }
        uint8_t digest[32];
        aks_crypto::sha256(out, SlotOffsets::kDigestOffset, digest);
        memcpy(out + SlotOffsets::kDigestOffset, digest, 32);
        aks_crypto::wipeMemory(digest, sizeof digest);
    }

    bool decode(const uint8_t in[kSlotSize]) {
        clear();
        if (!in) return false;
        uint8_t digest[32];
        aks_crypto::sha256(in, SlotOffsets::kDigestOffset, digest);
        const bool digestOk = aks_crypto::ctEqual(digest, in + SlotOffsets::kDigestOffset, 32);
        aks_crypto::wipeMemory(digest, sizeof digest);
        if (!digestOk) return false;
        if (aks_crypto::loadLe32(in + SlotOffsets::kMagic) != kSlotMagic) return false;
        const uint32_t version = aks_crypto::loadLe32(in + SlotOffsets::kVersion);
        if (version != kSlotVersion && version != kSlotVersionUsers) return false;
        flags = aks_crypto::loadLe32(in + SlotOffsets::kFlags);
        generation = aks_crypto::loadLe64(in + SlotOffsets::kGeneration);
        if (generation == 0u) return false;
        memcpy(wrappedClass, in + SlotOffsets::kWrappedClass, sizeof wrappedClass);
        memcpy(ownershipTag, in + SlotOffsets::kOwnershipTag, kVerifierBytes);
        if (version == kSlotVersionUsers) {
            for (uint32_t i = 0; i < kMaxEntries; ++i) {
                const uint8_t *at = in + SlotOffsets::kEntries + i * SlotOffsets::kEntryStride;
                PasscodeEntry &e = entries[i];
                e.flags = aks_crypto::loadLe32(at + SlotOffsets::kEntryFlags);
                if (!(e.flags & kEntryUsed)) continue;
                e.uid = aks_crypto::loadLe32(at + SlotOffsets::kEntryUid);
                e.kdf.id = aks_crypto::loadLe32(at + SlotOffsets::kEntryKdfId);
                e.kdf.passes = aks_crypto::loadLe32(at + SlotOffsets::kEntryKdfPasses);
                e.kdf.memKiB = aks_crypto::loadLe32(at + SlotOffsets::kEntryKdfMemKiB);
                e.kdf.pbkdf2Iters = aks_crypto::loadLe32(at + SlotOffsets::kEntryPbkdf2Iters);
                e.failedAttempts = aks_crypto::loadLe32(at + SlotOffsets::kEntryFailedAttempts);
                memcpy(e.salt, at + SlotOffsets::kEntrySalt, kSaltBytes);
                memcpy(e.wrappedMaster, at + SlotOffsets::kEntryWrappedMaster, kWrappedKeyBytes);
            }
            return (flags & kSlotFlagHasPasscode) && perUser();
        }
        if (!(flags & kSlotFlagHasPasscode)) {
            memcpy(wrappedMaster, in + SlotOffsets::kWrappedMaster, kWrappedKeyBytes);
            return true;
        }
        PasscodeEntry &device = *add(kUidShared, false);
        device.kdf.id = aks_crypto::loadLe32(in + SlotOffsets::kKdfId);
        device.kdf.passes = aks_crypto::loadLe32(in + SlotOffsets::kKdfPasses);
        device.kdf.memKiB = aks_crypto::loadLe32(in + SlotOffsets::kKdfMemKiB);
        device.kdf.pbkdf2Iters = aks_crypto::loadLe32(in + SlotOffsets::kPbkdf2Iters);
        device.failedAttempts = aks_crypto::loadLe32(in + SlotOffsets::kFailedAttempts);
        memcpy(device.salt, in + SlotOffsets::kSalt, kSaltBytes);
        memcpy(device.wrappedMaster, in + SlotOffsets::kWrappedMaster, kWrappedKeyBytes);
        return true;
    }
};

// Staged lock-free passcode derivation bundle for two-phase change/set/unlock.
struct PreparedKey {
    bool valid = false;
    uint32_t kdfId = kKdfNone;
    uint32_t passes = 0;
    uint32_t memKiB = 0;
    uint32_t pbkdf2Iters = 0;
    uint8_t salt[kSaltBytes] = {};
    uint8_t kek[kKeyBytes] = {};

    void clear() {
        aks_crypto::wipeMemory(this, sizeof *this);
    }
    ~PreparedKey() { clear(); }
};

class KeybagEngine {
    bool initialized_ = false;
    bool corrupted_ = false;
    bool hasPasscode_ = false;
    bool hasOwnership_ = false;
    bool locked_ = false;
    bool unlockedSinceBoot_ = true;
    bool classLoaded_[kNumClasses] = {};
    uint32_t activeSlot_ = 0;
    uint64_t generation_ = 0;
    bool usersFromDisk_ = false;  // the bag was read in version 2, not converted since
    bool keepsVersion1_ = false;  // the other slot is the version 1 bag from before the conversion
    SlotImage slot_ = {};
    uint8_t raw_[kSlotSize] = {};  // not on the stack: the file system runs below storeLocked()
    uint8_t masterKey_[kKeyBytes] = {};
    uint8_t classKey_[kNumClasses][kKeyBytes] = {};
    // Software stand-in for the SEP-held biometric unlock key: the master key
    // observed at the last passcode unlock, retained across screen lock only.
    uint8_t bioMasterKey_[kKeyBytes] = {};
    bool bioMasterValid_ = false;

    static bool isAllZero(const uint8_t *p, size_t n) {
        uint8_t acc = 0;
        for (size_t i = 0; i < n; ++i) acc |= p[i];
        return acc == 0;
    }

    static void deriveKekFromDevice(const KeybagCallbacks &cb, uint8_t out[kKeyBytes]) {
        uint8_t dk[kKeyBytes] = {};
        if (cb.deviceKey && cb.deviceKey(cb.ctx, dk)) {
            static const char domain[] = "UniXNU Keybag Device KEK v1";
            aks_crypto::Sha256 h;
            h.update(domain, sizeof domain - 1);
            h.update(dk, sizeof dk);
            h.final(out);
            aks_crypto::wipeMemory(dk, sizeof dk);
        } else {
            memset(out, 0, kKeyBytes);
        }
    }

    static bool deriveCompositeKek(const KeybagCallbacks &cb, const uint8_t passKek[kKeyBytes],
                                   uint8_t out[kKeyBytes]) {
        uint8_t dk[kKeyBytes] = {};
        if (!cb.deviceKey || !cb.deviceKey(cb.ctx, dk)) return false;
        static const char domain[] = "UniXNU Keybag Passcode KEK v1";
        aks_crypto::Sha256 h;
        h.update(domain, sizeof domain - 1);
        h.update(dk, sizeof dk);
        h.update(passKek, kKeyBytes);
        h.final(out);
        aks_crypto::wipeMemory(dk, sizeof dk);
        return true;
    }

    bool unwrapAllClassesLocked() {
        for (uint32_t i = 0; i < kNumClasses; ++i) {
            if (!aks_crypto::aes256KeyUnwrap(masterKey_, slot_.wrappedClass[i], kWrappedKeyBytes, classKey_[i])) {
                clearSecretsLocked();
                return false;
            }
            classLoaded_[i] = true;
        }
        return true;
    }

    void clearSecretsLocked() {
        aks_crypto::wipeMemory(masterKey_, sizeof masterKey_);
        aks_crypto::wipeMemory(classKey_, sizeof classKey_);
        aks_crypto::wipeMemory(bioMasterKey_, sizeof bioMasterKey_);
        bioMasterValid_ = false;
        for (uint32_t i = 0; i < kNumClasses; ++i) classLoaded_[i] = false;
    }

    void lockVolatileClassesLocked() {
        // Class A and P keys are wiped from RAM while locked; C and D remain available after first unlock. B is not wiped:
        // version 1 wrapped AfterFirstUnlock items (ck) with it. classAvailable() closes class 2 instead.
        aks_crypto::wipeMemory(classKey_[kIdxA], kKeyBytes);
        aks_crypto::wipeMemory(classKey_[kIdxP], kKeyBytes);
        classLoaded_[kIdxA] = false;
        classLoaded_[kIdxP] = false;
        aks_crypto::wipeMemory(masterKey_, sizeof masterKey_);
    }

    bool classAvailable(ClassIndex idx, uint32_t rawClass) const {
        return classLoaded_[idx] && !(locked_ && rawClass == 2u);
    }

    bool anyEntryUnlockedLocked() const {
        for (const PasscodeEntry &e : slot_.entries) {
            if ((e.flags & kEntryUsed) && e.unlockedNow) return true;
        }
        return false;
    }

    // Device-level state follows the entries: the master key and volatile classes stay loaded while any entry is unlocked.
    // Per-user state is answering(uid)->unlockedNow/everUnlocked.
    void syncDeviceLockLocked() {
        if (!hasPasscode_) {
            locked_ = false;
            unlockedSinceBoot_ = true;
            return;
        }
        if (anyEntryUnlockedLocked()) {
            locked_ = false;
            unlockedSinceBoot_ = true;
            return;
        }
        locked_ = true;
        lockVolatileClassesLocked();
    }

    void markUnlockedLocked(uint32_t uid, uint32_t matchedUid) {
        if (PasscodeEntry *matched = slot_.find(matchedUid, false)) {
            matched->unlockedNow = true;
            matched->everUnlocked = true;
        }
        if (PasscodeEntry *own = slot_.find(uid, false)) {
            own->unlockedNow = true;
            own->everUnlocked = true;
        }
    }

    void markAllEntriesUnlockedLocked() {
        for (PasscodeEntry &e : slot_.entries) {
            if (e.flags & kEntryUsed) {
                e.unlockedNow = true;
                e.everUnlocked = true;
            }
        }
    }

    // Writes `next` as the new state, and only then makes it the current one. The version 1 slot from before a conversion is left
    // alone while it is kept, which costs nothing: a torn write falls back to it.
    bool storeLocked(const KeybagCallbacks &cb, SlotImage &next) {
        if (!cb.writeSlot) return false;
        const uint32_t target = (generation_ == 0u) ? 0u : keepsVersion1_ ? activeSlot_ : (1u - activeSlot_);
        next.generation = generation_ + 1u;
        next.encode(raw_);
        const bool ok = cb.writeSlot(cb.ctx, target, raw_);
        if (!ok) return false;
        if (next.perUser() && !slot_.perUser() && generation_ != 0u) {
            keepsVersion1_ = true;
            usersFromDisk_ = false;
        } else if (!next.perUser()) {
            keepsVersion1_ = false;
        }
        slot_ = next;
        activeSlot_ = target;
        generation_ = next.generation;
        return true;
    }

    // The entry whose passcode `uid` has to give: their own, or the device's while they have none.
    const PasscodeEntry *answering(uint32_t uid) const {
        const PasscodeEntry *own = slot_.find(uid, false);
        return own ? own : slot_.find(kUidShared, false);
    }

    struct Match {
        uint32_t uid = kUidShared;
        bool pending = false;
    };

    // Unwraps the master key with the passcode of `uid`. `pendingKey` is the same passcode derived for that user's pending entry.
    int32_t openMasterLocked(uint32_t uid, const PreparedKey &key, const PreparedKey *pendingKey, const KeybagCallbacks &cb,
                             uint8_t master[kKeyBytes], Match &match, bool recordFailure = true) {
        const PasscodeEntry *entry = answering(uid);
        if (!entry) return kStatusNotFound;
        match.uid = entry->uid;
        if (blockedRemainingSec(cb, uid) > 0u) return kStatusBlocked;
        // Each key goes with the entry that has its salt: another caller may have made the pending entry the current one meanwhile.
        const PasscodeEntry *const pendingEntry = slot_.find(entry->uid, true);
        const struct { const PasscodeEntry *entry; const PreparedKey *key; } tries[] = {
            {pendingEntry, pendingKey}, {entry, pendingKey}, {entry, &key}};
        bool tried = false;
        for (const auto &t : tries) {
            // A key derived for an entry that was replaced meanwhile is no guess at the present one.
            if (!t.entry || !t.key || !t.key->valid || t.key->kdfId != t.entry->kdf.id ||
                !aks_crypto::ctEqual(t.key->salt, t.entry->salt, kSaltBytes)) continue;
            tried = true;
            uint8_t compositeKek[kKeyBytes];
            if (!deriveCompositeKek(cb, t.key->kek, compositeKek)) return kStatusError;
            const bool ok = aks_crypto::aes256KeyUnwrap(compositeKek, t.entry->wrappedMaster, kWrappedKeyBytes, master);
            aks_crypto::wipeMemory(compositeKek, sizeof compositeKek);
            if (ok) {
                match.pending = (t.entry->flags & kEntryPending) != 0u;
                return kStatusSuccess;
            }
        }
        aks_crypto::wipeMemory(master, kKeyBytes);
        if (!tried) return kStatusWrongPasscode;
        if (!recordFailure) return kStatusWrongPasscode;
        recordFailureLocked(match.uid, cb);
        return blockedRemainingSec(cb, uid) > 0u ? kStatusBlocked : kStatusWrongPasscode;
    }

    // The matched passcode is the user's passcode from now on, without a record of failures.
    static bool acceptMatch(SlotImage &image, const Match &match) {
        PasscodeEntry *current = image.find(match.uid, false);
        if (match.pending) {
            PasscodeEntry *pending = image.find(match.uid, true);
            const bool wasUnlocked = current ? current->unlockedNow : false;
            const bool everUnlocked = current ? current->everUnlocked : false;
            SlotImage::drop(current);
            pending->flags &= ~kEntryPending;
            pending->failedAttempts = 0u;
            pending->unlockedNow = wasUnlocked;
            pending->everUnlocked = everUnlocked;
            return true;
        }
        const bool changed = current->failedAttempts != 0u || current->blockedUntilSec != 0u;
        current->failedAttempts = 0u;
        current->blockedUntilSec = 0u;
        return changed;
    }

    // After a correct passcode: retires what it replaces, gives a user of the device passcode an entry of their own, and lets go of
    // the version 1 slot once a bag that was read in version 2 has been opened. A failed write leaves the rest for the next time, but
    // not the version 1 slot: it may be damaged already, and the next write must not go over the only good one.
    void settleLocked(uint32_t uid, const Match &match, const KeybagCallbacks &cb) {
        SlotImage next = slot_;
        bool changed = acceptMatch(next, match);
        if (match.uid != uid) {
            if (PasscodeEntry *own = next.addUser(uid)) {
                const uint32_t ownUid = own->uid, ownFlags = own->flags;
                *own = *next.find(match.uid, false);
                own->uid = ownUid;
                own->flags = ownFlags;
                changed = true;
            }
        }
        const bool release = keepsVersion1_ && usersFromDisk_ && match.uid != kUidShared;
        if (changed || release) {
            if (release) keepsVersion1_ = false;
            if (storeLocked(cb, next)) {
                // Twice, so that the other slot does not keep the retired passcode's wrapping.
                if (match.pending) (void)storeLocked(cb, next);
            } else if (!match.pending) {
                (void)acceptMatch(slot_, match);
            }
        }
        next.clear();
    }

    static bool wrapMaster(const KeybagCallbacks &cb, const PreparedKey &key, const uint8_t master[kKeyBytes], PasscodeEntry &entry) {
        uint8_t compositeKek[kKeyBytes];
        if (!deriveCompositeKek(cb, key.kek, compositeKek)) return false;
        entry.kdf = {key.kdfId, key.passes, key.memKiB, key.pbkdf2Iters};
        entry.failedAttempts = 0u;
        entry.blockedUntilSec = 0u;
        memcpy(entry.salt, key.salt, kSaltBytes);
        const bool ok = aks_crypto::aes256KeyWrap(compositeKek, master, kKeyBytes, entry.wrappedMaster);
        aks_crypto::wipeMemory(compositeKek, sizeof compositeKek);
        return ok;
    }

public:
    ~KeybagEngine() {
        clearSecretsLocked();
        slot_.clear();
    }

    // Pure lock-free KDF derivation (call outside any mutex).
    static bool derivePasscodeKey(const KeybagCallbacks &cb, const uint8_t *passcode, size_t passLen,
                                  const uint8_t salt[kSaltBytes], const KdfParams &params,
                                  PreparedKey &out) {
        out.clear();
        if (!passcode || passLen == 0u || passLen > kMaxPasscodeBytes || !salt) return false;
        if (params.id == kKdfArgon2id) {
            const size_t need = aks_crypto::argon2idScratchBytes(params.memKiB);
            if (!cb.allocScratch || !cb.freeScratch) return false;
            void *scratch = cb.allocScratch(cb.ctx, need);
            if (!scratch) return false;
            const bool ok = aks_crypto::argon2id(
                passcode, passLen, salt, kSaltBytes,
                params.passes ? params.passes : 1u,
                params.memKiB,
                static_cast<uint8_t *>(scratch), need,
                out.kek, kKeyBytes);
            cb.freeScratch(cb.ctx, scratch, need);
            if (!ok) {
                out.clear();
                return false;
            }
            out.valid = true;
            out.kdfId = kKdfArgon2id;
            out.passes = params.passes ? params.passes : 1u;
            out.memKiB = params.memKiB;
            memcpy(out.salt, salt, kSaltBytes);
            return true;
        }
        if (params.id == kKdfPbkdf2Sha256) {
            const uint32_t iters = params.pbkdf2Iters ? params.pbkdf2Iters : kDefaultPbkdf2Iterations;
            if (!aks_crypto::pbkdf2HmacSha256(passcode, passLen, salt, kSaltBytes, iters, out.kek, kKeyBytes)) {
                out.clear();
                return false;
            }
            out.valid = true;
            out.kdfId = kKdfPbkdf2Sha256;
            out.pbkdf2Iters = iters;
            memcpy(out.salt, salt, kSaltBytes);
            return true;
        }
        return false;
    }

    // Loads from dual 4 KiB slot images; handles absent (fresh passwordless), single-slot torn write,
    // and dual-slot corruption (fail-closed).
    int32_t loadFromSlots(const uint8_t *slot0Raw, const uint8_t *slot1Raw, const KeybagCallbacks &cb) {
        clearSecretsLocked();
        slot_.clear();
        initialized_ = false;
        corrupted_ = false;
        hasPasscode_ = false;
        hasOwnership_ = false;
        locked_ = false;
        unlockedSinceBoot_ = true;
        activeSlot_ = 0u;
        generation_ = 0u;
        usersFromDisk_ = false;
        keepsVersion1_ = false;

        const bool empty0 = (!slot0Raw || isAllZero(slot0Raw, kSlotSize));
        const bool empty1 = (!slot1Raw || isAllZero(slot1Raw, kSlotSize));
        if (empty0 && empty1) {
            initialized_ = true;
            return kStatusSuccess;  // fresh passwordless state
        }

        SlotImage s0, s1;
        const bool ok0 = !empty0 && s0.decode(slot0Raw);
        const bool ok1 = !empty1 && s1.decode(slot1Raw);
        if (!ok0 && !ok1) {
            corrupted_ = true;
            locked_ = true;
            unlockedSinceBoot_ = false;
            initialized_ = true;
            return kStatusNotPermitted;  // fail closed on dual-slot corruption
        }

        if (ok0 && (!ok1 || s0.generation >= s1.generation)) {
            slot_ = s0;
            activeSlot_ = 0u;
        } else {
            slot_ = s1;
            activeSlot_ = 1u;
        }
        usersFromDisk_ = slot_.perUser();
        keepsVersion1_ = usersFromDisk_ && (activeSlot_ == 0u ? ok1 && !s1.perUser() : ok0 && !s0.perUser());
        s0.clear();
        s1.clear();

        generation_ = slot_.generation;
        hasPasscode_ = (slot_.flags & kSlotFlagHasPasscode) != 0u;
        hasOwnership_ = (slot_.flags & kSlotFlagHasOwnership) != 0u;
        // Not a stored deadline: the clock is uptime, so one recorded before a restart could block for hours or not at all.
        for (PasscodeEntry &e : slot_.entries) startBackoff(e, cb);
        initialized_ = true;

        if (!hasPasscode_) {
            // Passwordless keybag: unwrap with device key.
            uint8_t kek[kKeyBytes];
            deriveKekFromDevice(cb, kek);
            if (!aks_crypto::aes256KeyUnwrap(kek, slot_.wrappedMaster, kWrappedKeyBytes, masterKey_) ||
                !unwrapAllClassesLocked()) {
                aks_crypto::wipeMemory(kek, sizeof kek);
                corrupted_ = true;
                locked_ = true;
                unlockedSinceBoot_ = false;
                return kStatusNotPermitted;
            }
            aks_crypto::wipeMemory(kek, sizeof kek);
            locked_ = false;
            unlockedSinceBoot_ = true;
            return kStatusSuccess;
        }

        // Passcode is set: start locked until unlock() verifies the passcode.
        locked_ = true;
        unlockedSinceBoot_ = false;
        return kStatusSuccess;
    }

    // Initializes a fresh passwordless keybag with random master + class keys and persists it.
    int32_t initPasswordless(const KeybagCallbacks &cb) {
        if (!cb.randomBytes || !cb.deviceKey || !cb.writeSlot) return kStatusUnsupported;
        uint8_t newMaster[kKeyBytes];
        uint8_t newClass[kNumClasses][kKeyBytes];
        if (!cb.randomBytes(cb.ctx, newMaster, kKeyBytes)) return kStatusError;
        for (uint32_t i = 0; i < kNumClasses; ++i) {
            if (!cb.randomBytes(cb.ctx, newClass[i], kKeyBytes)) {
                aks_crypto::wipeMemory(newMaster, sizeof newMaster);
                aks_crypto::wipeMemory(newClass, sizeof newClass);
                return kStatusError;
            }
        }
        SlotImage next;
        uint8_t kek[kKeyBytes];
        deriveKekFromDevice(cb, kek);
        bool ok = aks_crypto::aes256KeyWrap(kek, newMaster, kKeyBytes, next.wrappedMaster);
        for (uint32_t i = 0; ok && i < kNumClasses; ++i) {
            ok = aks_crypto::aes256KeyWrap(newMaster, newClass[i], kKeyBytes, next.wrappedClass[i]);
        }
        aks_crypto::wipeMemory(kek, sizeof kek);
        if (!ok || !storeLocked(cb, next)) {
            aks_crypto::wipeMemory(newMaster, sizeof newMaster);
            aks_crypto::wipeMemory(newClass, sizeof newClass);
            next.clear();
            return kStatusError;
        }
        memcpy(masterKey_, newMaster, kKeyBytes);
        memcpy(classKey_, newClass, sizeof newClass);
        for (uint32_t i = 0; i < kNumClasses; ++i) classLoaded_[i] = true;
        hasPasscode_ = false;
        hasOwnership_ = false;
        corrupted_ = false;
        locked_ = false;
        unlockedSinceBoot_ = true;
        initialized_ = true;
        aks_crypto::wipeMemory(newMaster, sizeof newMaster);
        aks_crypto::wipeMemory(newClass, sizeof newClass);
        next.clear();
        return kStatusSuccess;
    }

    // Wipes both slots and returns to clean passwordless state (passcode_reset=1 recovery).
    int32_t reset(const KeybagCallbacks &cb) {
        clearSecretsLocked();
        slot_.clear();
        if (cb.writeSlot) {
            uint8_t zeros[kSlotSize];
            memset(zeros, 0, sizeof zeros);
            if (!cb.writeSlot(cb.ctx, 0u, zeros) || !cb.writeSlot(cb.ctx, 1u, zeros)) {
                return kStatusError;
            }
        }
        initialized_ = true;
        corrupted_ = false;
        hasPasscode_ = false;
        hasOwnership_ = false;
        locked_ = false;
        unlockedSinceBoot_ = true;
        activeSlot_ = 0u;
        generation_ = 0u;
        usersFromDisk_ = false;
        keepsVersion1_ = false;
        return kStatusSuccess;
    }

    bool isInitialized() const { return initialized_; }
    bool isCorrupted() const { return corrupted_; }
    bool hasPasscode() const { return hasPasscode_; }
    bool hasOwnership() const { return hasOwnership_; }
    bool isLocked() const { return locked_; }
    bool isLocked(uint32_t uid) const {
        if (!initialized_ || corrupted_) return true;
        if (!hasPasscode_) return false;
        const PasscodeEntry *e = answering(uid);
        return !e || !e->unlockedNow;
    }
    bool unlockedSinceBoot() const { return unlockedSinceBoot_; }
    bool hasUsers() const { return slot_.perUser(); }
    bool keepsVersion1() const { return keepsVersion1_; }
    bool hasOwnPasscode(uint32_t uid) const { return slot_.find(uid, false) != nullptr; }
    bool hasPasscodeEntry(uint32_t uid, bool pending = false) const { return passcodeEntry(uid, pending) != nullptr; }
    uint32_t failedAttempts(uint32_t uid) const {
        const PasscodeEntry *e = answering(uid);
        return e ? e->failedAttempts : 0u;
    }
    // The most of any user.
    uint32_t failedAttempts() const {
        uint32_t most = 0u;
        for (const PasscodeEntry &e : slot_.entries) if (e.failedAttempts > most) most = e.failedAttempts;
        return most;
    }
    // Lists the users with a passcode (kUidShared for the device's); bit i of pendingMask is set when user i has a pending one.
    size_t listUsers(uint32_t *uids, size_t capacity, uint32_t &pendingMask) const {
        size_t n = 0;
        pendingMask = 0u;
        for (const PasscodeEntry &e : slot_.entries) {
            if (!(e.flags & kEntryUsed) || (e.flags & kEntryPending) || n >= capacity) continue;
            if (slot_.find(e.uid, true)) pendingMask |= 1u << n;
            uids[n++] = e.uid;
        }
        return n;
    }
    uint64_t generation() const { return generation_; }

    uint32_t blockedRemainingSec(const KeybagCallbacks &cb, uint32_t uid) const {
        const PasscodeEntry *e = answering(uid);
        return e ? remainingSec(*e, cb) : 0u;
    }
    // The longest wait of any user.
    uint32_t blockedRemainingSec(const KeybagCallbacks &cb) const {
        uint32_t most = 0u;
        for (const PasscodeEntry &e : slot_.entries) {
            const uint32_t left = remainingSec(e, cb);
            if (left > most) most = left;
        }
        return most;
    }

    uint32_t stateFlags() const {
        uint32_t f = 0u;
        if (locked_ || corrupted_) f |= kStateLocked;
        if (!hasPasscode_) f |= kStateNoPasscode;
        if (unlockedSinceBoot_) f |= kStateUnlockedSinceBoot;
        return f;
    }

    uint32_t stateFlagsFor(uint32_t uid) const {
        if (corrupted_) return kStateLocked | (!hasPasscode_ ? kStateNoPasscode : 0u);
        if (!hasPasscode_) return kStateNoPasscode | kStateUnlockedSinceBoot;
        const PasscodeEntry *e = answering(uid);
        uint32_t f = 0u;
        if (!e || !e->unlockedNow) f |= kStateLocked;
        if (e && e->everUnlocked) f |= kStateUnlockedSinceBoot;
        return f;
    }

    uint32_t lockState() const {
        if (corrupted_ || locked_) return kLockLocked;
        if (!hasPasscode_) return kLockDisabled;
        return kLockUnlocked;
    }

    uint32_t lockStateFor(uint32_t uid) const {
        if (corrupted_) return kLockLocked;
        if (!hasPasscode_) return kLockDisabled;
        return isLocked(uid) ? kLockLocked : kLockUnlocked;
    }

    KdfParams activeKdfParams(uint32_t uid = kUidShared, bool pending = false) const {
        const PasscodeEntry *e = passcodeEntry(uid, pending);
        return e ? e->kdf : KdfParams{};
    }

    const uint8_t *activeSalt(uint32_t uid = kUidShared, bool pending = false) const {
        static const uint8_t none[kSaltBytes] = {};
        const PasscodeEntry *e = passcodeEntry(uid, pending);
        return e ? e->salt : none;
    }

    int32_t lock() {
        if (!initialized_) return kStatusNotPermitted;
        if (corrupted_) return kStatusNotPermitted;
        if (!hasPasscode_) return kStatusSuccess;
        for (PasscodeEntry &e : slot_.entries) {
            if (e.flags & kEntryUsed) e.unlockedNow = false;
        }
        locked_ = true;
        lockVolatileClassesLocked();
        return kStatusSuccess;
    }

    // Locks one user's bag (their own entry, or the device entry while they have none).
    int32_t lockUser(uint32_t uid) {
        if (!initialized_) return kStatusNotPermitted;
        if (corrupted_) return kStatusNotPermitted;
        if (!hasPasscode_) return kStatusSuccess;
        PasscodeEntry *e = slot_.find(uid, false);
        if (!e) e = slot_.find(kUidShared, false);
        if (!e) return kStatusNotPermitted;
        e->unlockedNow = false;
        syncDeviceLockLocked();
        return kStatusSuccess;
    }

    // Unlocks keybag using a pre-derived passcode key (lock-free KDF path).
    int32_t unlockWithPrepared(const PreparedKey &key, const KeybagCallbacks &cb, uint32_t uid = kUidShared,
                               const PreparedKey *pendingKey = nullptr) {
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!hasPasscode_) {
            locked_ = false;
            unlockedSinceBoot_ = true;
            return kStatusSuccess;
        }
        uint8_t candidateMaster[kKeyBytes];
        Match match;
        const int32_t rc = openMasterLocked(uid, key, pendingKey, cb, candidateMaster, match);
        if (rc != kStatusSuccess) return rc;

        // Unwrap all class keys using the verified master key.
        uint8_t candidateClass[kNumClasses][kKeyBytes];
        for (uint32_t i = 0; i < kNumClasses; ++i) {
            if (!aks_crypto::aes256KeyUnwrap(candidateMaster, slot_.wrappedClass[i],
                                             kWrappedKeyBytes, candidateClass[i])) {
                aks_crypto::wipeMemory(candidateMaster, sizeof candidateMaster);
                aks_crypto::wipeMemory(candidateClass, sizeof candidateClass);
                return kStatusError;
            }
        }
        memcpy(masterKey_, candidateMaster, kKeyBytes);
        memcpy(classKey_, candidateClass, sizeof candidateClass);
        memcpy(bioMasterKey_, candidateMaster, kKeyBytes);
        bioMasterValid_ = true;
        for (uint32_t i = 0; i < kNumClasses; ++i) classLoaded_[i] = true;
        aks_crypto::wipeMemory(candidateMaster, sizeof candidateMaster);
        aks_crypto::wipeMemory(candidateClass, sizeof candidateClass);

        locked_ = false;
        unlockedSinceBoot_ = true;
        settleLocked(uid, match, cb);
        markUnlockedLocked(uid, match.uid);
        return kStatusSuccess;
    }

    bool canBioUnlock() const { return hasPasscode_ && !corrupted_ && initialized_ && bioMasterValid_; }

    // Re-unlocks the keybag after a Touch ID match using the master key cached
    // at the last passcode unlock since boot. Software trust only (no SEP).
    int32_t unlockWithBioMaster() {
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!hasPasscode_) {
            locked_ = false;
            unlockedSinceBoot_ = true;
            return kStatusSuccess;
        }
        if (!bioMasterValid_) return kStatusNotPermitted;
        uint8_t candidateClass[kNumClasses][kKeyBytes];
        for (uint32_t i = 0; i < kNumClasses; ++i) {
            if (!aks_crypto::aes256KeyUnwrap(bioMasterKey_, slot_.wrappedClass[i],
                                             kWrappedKeyBytes, candidateClass[i])) {
                aks_crypto::wipeMemory(candidateClass, sizeof candidateClass);
                return kStatusError;
            }
        }
        memcpy(masterKey_, bioMasterKey_, kKeyBytes);
        memcpy(classKey_, candidateClass, sizeof candidateClass);
        aks_crypto::wipeMemory(candidateClass, sizeof candidateClass);
        for (uint32_t i = 0; i < kNumClasses; ++i) classLoaded_[i] = true;
        markAllEntriesUnlockedLocked();
        locked_ = false;
        unlockedSinceBoot_ = true;
        return kStatusSuccess;
    }

    // Verifies a passcode without altering the locked/unlocked state (supports ACM / OpenDirectory).
    int32_t verifyWithPrepared(const PreparedKey &key, const KeybagCallbacks &cb, uint32_t uid = kUidShared,
                               const PreparedKey *pendingKey = nullptr, bool recordFailure = true) {
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!hasPasscode_) return kStatusNotFound;
        uint8_t master[kKeyBytes];
        Match match;
        const int32_t rc = openMasterLocked(uid, key, pendingKey, cb, master, match, recordFailure);
        aks_crypto::wipeMemory(master, sizeof master);
        if (rc == kStatusSuccess) settleLocked(uid, match, cb);
        return rc;
    }

    // Changes the passcode of `uid`, or adds a user when `authUid` is someone else. A change is added beside the present passcode:
    // both work until the new one is used, so the account's own password can change in between and either outcome still opens the bag.
    int32_t setUserPasscode(uint32_t authUid, const PreparedKey &authKey, const PreparedKey *authPendingKey,
                            uint32_t uid, const PreparedKey &newKey, const KeybagCallbacks &cb) {
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (uid == kUidShared || !newKey.valid || !cb.deviceKey || !cb.writeSlot) return kStatusBadArgument;
        if (!hasPasscode_) return kStatusNotFound;
        const bool change = uid == authUid;
        // The version 1 slot, which a conversion leaves behind, would go on accepting the old passcode.
        if (change && (keepsVersion1_ || !slot_.perUser())) return kStatusNotReady;
        // Whoever knows one user's passcode may let another user in, not take over their entry.
        if (!change && slot_.find(uid, false)) return kStatusNotPermitted;

        uint8_t master[kKeyBytes];
        Match match;
        int32_t rc = openMasterLocked(authUid, authKey, authPendingKey, cb, master, match);
        if (rc != kStatusSuccess) return rc;
        SlotImage next = slot_;
        (void)acceptMatch(next, match);
        PasscodeEntry *entry = nullptr;
        if (!change || next.find(uid, false)) {
            if (change) SlotImage::drop(next.find(uid, true));
            entry = change ? next.add(uid, true) : next.addUser(uid);
        } else if (PasscodeEntry *own = next.add(uid, false)) {
            const uint32_t ownFlags = own->flags;
            *own = *next.find(match.uid, false);
            own->uid = uid;
            own->flags = ownFlags;
            entry = next.add(uid, true);
        }
        if (!entry) {
            rc = kStatusNoSpace;
        } else if (!wrapMaster(cb, newKey, master, *entry) || !storeLocked(cb, next)) {
            rc = kStatusError;
        } else if (match.pending) {
            (void)storeLocked(cb, next);  // the other slot still has the passcode that this use of the pending one retires
        }
        aks_crypto::wipeMemory(master, sizeof master);
        next.clear();
        return rc;
    }

    // Takes a user's passcode away (kUidShared for the device's). The passcode that allows it must be another one.
    int32_t removeUserPasscode(uint32_t authUid, const PreparedKey &authKey, const PreparedKey *authPendingKey,
                               uint32_t uid, const KeybagCallbacks &cb) {
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!hasPasscode_) return kStatusNotFound;
        const PasscodeEntry *auth = answering(authUid);
        if (uid == authUid || (auth && auth->uid == uid)) return kStatusBadArgument;
        if (!slot_.find(uid, false)) return kStatusNotFound;
        if (uid == kUidShared && keepsVersion1_) return kStatusNotReady;
        uint8_t master[kKeyBytes];
        Match match;
        int32_t rc = openMasterLocked(authUid, authKey, authPendingKey, cb, master, match);
        aks_crypto::wipeMemory(master, sizeof master);
        if (rc != kStatusSuccess) return rc;
        SlotImage next = slot_;
        (void)acceptMatch(next, match);
        SlotImage::drop(next.find(uid, false));
        SlotImage::drop(next.find(uid, true));
        // Twice, so that the other slot does not keep it.
        if (!storeLocked(cb, next)) {
            rc = kStatusError;
        } else if (!keepsVersion1_) {
            (void)storeLocked(cb, next);
        }
        next.clear();
        return rc;
    }

    // Two-phase secret change of the device passcode: verifies oldPrepared (required when hasPasscode_), wraps the existing
    // master key under newPrepared (preserving all class keys & wrapped keychain blobs!), persists
    // atomically to the alternate slot, and commits in memory only after durable write succeeds.
    int32_t commitPasscodeChange(const PreparedKey *oldPrepared,
                                 const PreparedKey &newPrepared,
                                 const KeybagCallbacks &cb) {
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!newPrepared.valid || !cb.deviceKey || !cb.writeSlot) return kStatusBadArgument;
        if (hasPasscode_) {
            // macOS tries this without an old passcode when a user first logs in. That is no guess at the passcode.
            if (!oldPrepared || !oldPrepared->valid || !slot_.find(kUidShared, false)) return kStatusWrongPasscode;
            uint8_t verifiedMaster[kKeyBytes];
            Match match;
            const int32_t rc = openMasterLocked(kUidShared, *oldPrepared, nullptr, cb, verifiedMaster, match);
            if (rc != kStatusSuccess) return rc;
            if (keepsVersion1_) {
                aks_crypto::wipeMemory(verifiedMaster, sizeof verifiedMaster);
                return kStatusNotReady;
            }
            memcpy(masterKey_, verifiedMaster, kKeyBytes);
            aks_crypto::wipeMemory(verifiedMaster, sizeof verifiedMaster);
        } else if (!classLoaded_[kIdxD]) {
            // Ensure initial passwordless keys exist before enabling a passcode.
            int32_t initRc = initPasswordless(cb);
            if (initRc != kStatusSuccess) return initRc;
        }

        SlotImage next = slot_;
        next.flags |= kSlotFlagHasPasscode;
        aks_crypto::wipeMemory(next.wrappedMaster, sizeof next.wrappedMaster);
        PasscodeEntry *device = next.find(kUidShared, false);
        if (!device) device = next.add(kUidShared, false);
        if (!device || !wrapMaster(cb, newPrepared, masterKey_, *device) || !storeLocked(cb, next)) {
            next.clear();
            return kStatusError;
        }
        next.clear();
        if (PasscodeEntry *device = slot_.find(kUidShared, false)) {
            device->unlockedNow = true;
            device->everUnlocked = true;
        }
        hasPasscode_ = true;
        locked_ = false;
        unlockedSinceBoot_ = true;
        memcpy(bioMasterKey_, masterKey_, kKeyBytes);
        bioMasterValid_ = true;
        unwrapAllClassesLocked();
        return kStatusSuccess;
    }

    // Removes passcode (returns to passwordless keybag while keeping existing class keys intact).
    int32_t removePasscode(const PreparedKey &oldPrepared, const KeybagCallbacks &cb) {
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!hasPasscode_) return kStatusSuccess;
        if (slot_.perUser()) return kStatusUnsupported;
        uint8_t verifiedMaster[kKeyBytes];
        Match match;
        const int32_t rc = openMasterLocked(kUidShared, oldPrepared, nullptr, cb, verifiedMaster, match);
        if (rc != kStatusSuccess) return rc;
        uint8_t devKek[kKeyBytes];
        deriveKekFromDevice(cb, devKek);
        SlotImage next = slot_;
        next.flags &= ~kSlotFlagHasPasscode;
        SlotImage::drop(next.find(kUidShared, false));
        const bool ok = aks_crypto::aes256KeyWrap(devKek, verifiedMaster, kKeyBytes, next.wrappedMaster) && storeLocked(cb, next);
        aks_crypto::wipeMemory(devKek, sizeof devKek);
        next.clear();
        if (!ok) {
            aks_crypto::wipeMemory(verifiedMaster, sizeof verifiedMaster);
            return kStatusError;
        }
        memcpy(masterKey_, verifiedMaster, kKeyBytes);
        aks_crypto::wipeMemory(verifiedMaster, sizeof verifiedMaster);
        hasPasscode_ = false;
        locked_ = false;
        unlockedSinceBoot_ = true;
        aks_crypto::wipeMemory(bioMasterKey_, sizeof bioMasterKey_);
        bioMasterValid_ = false;
        unwrapAllClassesLocked();
        return kStatusSuccess;
    }

    // Registers an ownership verifier tag (macOS aks_fv_new_verifier / aks_fv_owners_exist).
    int32_t enrollOwnershipTag(const uint8_t tag[kVerifierBytes], const KeybagCallbacks &cb) {
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!tag || !cb.writeSlot) return kStatusBadArgument;
        SlotImage next = slot_;
        next.flags |= kSlotFlagHasOwnership;
        memcpy(next.ownershipTag, tag, kVerifierBytes);
        const bool ok = storeLocked(cb, next);
        next.clear();
        if (!ok) return kStatusError;
        hasOwnership_ = true;
        return kStatusSuccess;
    }

    // Wraps a keychain item key under the requested protection class using RFC 3394 AES-256 Key Wrap.
    // NEVER returns kStatusBlocked (0xe007c008).
    int32_t wrapKey(uint32_t rawClass, const uint8_t *plain, size_t plainLen,
                    uint8_t *out, size_t outCap, size_t &outLen) const {
        outLen = 0;
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!plain || !plainLen || plainLen > kWrapMaxPlainBytes || !out) return kStatusBadArgument;
        ClassIndex idx;
        if (!mapProtectionClass(rawClass, idx)) return kStatusNotFound;
        if (idx == kIdxP && !hasPasscode_) return kStatusNotFound;
        if (!classAvailable(idx, rawClass)) return kStatusNotPermitted;

        // Plaintext payload: [len_le16, reserved(6)] + plain + zero pad to 8-byte boundary.
        uint8_t buf[8u + kWrapMaxPlainBytes];
        memset(buf, 0, sizeof buf);
        buf[0] = static_cast<uint8_t>(plainLen & 0xffu);
        buf[1] = static_cast<uint8_t>((plainLen >> 8) & 0xffu);
        buf[2] = static_cast<uint8_t>(rawClass & 0xffu);
        memcpy(buf + 8u, plain, plainLen);
        const size_t paddedLen = 8u + ((plainLen + 7u) & ~7u);
        const size_t needed = kWrapHeaderBytes + paddedLen + 8u;
        if (outCap < needed) {
            aks_crypto::wipeMemory(buf, paddedLen);
            return kStatusNoSpace;
        }
        aks_crypto::storeLe32(out, kWrapMagic);
        out[4] = kWrapVersion;
        out[5] = static_cast<uint8_t>(rawClass & 0xffu);
        out[6] = 0u;
        out[7] = 0u;
        const bool ok = aks_crypto::aes256KeyWrap(classKey_[idx], buf, paddedLen, out + kWrapHeaderBytes);
        aks_crypto::wipeMemory(buf, paddedLen);
        if (!ok) return kStatusError;
        outLen = needed;
        return kStatusSuccess;
    }

    // Unwraps a 'UXKW' RFC 3394 keychain blob under the requested protection class.
    // NEVER returns kStatusBlocked (0xe007c008).
    int32_t unwrapKey(uint32_t rawClass, const uint8_t *blob, size_t blobLen,
                      uint8_t *out, size_t outCap, size_t &outLen) const {
        outLen = 0;
        if (!initialized_ || corrupted_) return kStatusNotPermitted;
        if (!blob || blobLen < kWrapHeaderBytes + 24u || !out) return kStatusBadArgument;
        if (!isKeybagBlob(blob, blobLen)) return kStatusError;
        ClassIndex idx;
        if (!(blob[4] == kWrapVersion1 ? mapVersion1Class(rawClass, idx) : mapProtectionClass(rawClass, idx))) {
            return kStatusNotFound;
        }
        if (blob[5] != static_cast<uint8_t>(rawClass & 0xffu)) return kStatusError;
        if (idx == kIdxP && !hasPasscode_) return kStatusNotFound;
        if (!classAvailable(idx, rawClass)) return kStatusNotPermitted;

        const size_t wrappedLen = blobLen - kWrapHeaderBytes;
        if ((wrappedLen % 8u) != 0u || wrappedLen > 8u + 8u + kWrapMaxPlainBytes) return kStatusError;
        uint8_t buf[8u + kWrapMaxPlainBytes];
        if (!aks_crypto::aes256KeyUnwrap(classKey_[idx], blob + kWrapHeaderBytes, wrappedLen, buf)) {
            aks_crypto::wipeMemory(buf, sizeof buf);
            return kStatusError;
        }
        const size_t plainLen = static_cast<size_t>(buf[0]) | (static_cast<size_t>(buf[1]) << 8);
        const size_t avail = (wrappedLen - 8u) - 8u;
        if (plainLen == 0u || plainLen > avail || plainLen > kWrapMaxPlainBytes ||
            buf[2] != static_cast<uint8_t>(rawClass & 0xffu)) {
            aks_crypto::wipeMemory(buf, sizeof buf);
            return kStatusError;
        }
        if (outCap < plainLen) {
            aks_crypto::wipeMemory(buf, sizeof buf);
            return kStatusNoSpace;
        }
        memcpy(out, buf + 8u, plainLen);
        outLen = plainLen;
        aks_crypto::wipeMemory(buf, sizeof buf);
        return kStatusSuccess;
    }

    static bool isKeybagBlob(const uint8_t *blob, size_t blobLen) {
        return blob && blobLen >= kWrapHeaderBytes &&
               aks_crypto::loadLe32(blob) == kWrapMagic &&
               (blob[4] == kWrapVersion || blob[4] == kWrapVersion1);
    }

    // Serializes the active 4 KiB slot image (no plaintext keys exposed) for aks_save_bag.
    bool exportActiveSlot(uint8_t out[kSlotSize]) const {
        if (!out || !initialized_ || corrupted_) return false;
        slot_.encode(out);
        return true;
    }

    // Validates a serialized 4 KiB slot image (magic, version, SHA-256) for aks_load_bag.
    static bool validateSlotBlob(const uint8_t *blob, size_t blobLen) {
        if (!blob || blobLen != kSlotSize) return false;
        SlotImage img;
        const bool ok = img.decode(blob);
        img.clear();
        return ok;
    }

private:
    static uint32_t remainingSec(const PasscodeEntry &e, const KeybagCallbacks &cb) {
        if (!cb.nowSeconds || e.blockedUntilSec == 0u) return 0u;
        const uint64_t now = cb.nowSeconds(cb.ctx);
        if (now >= e.blockedUntilSec) return 0u;
        const uint64_t diff = e.blockedUntilSec - now;
        return diff > 0xffffffffULL ? 0xffffffffu : static_cast<uint32_t>(diff);
    }

    const PasscodeEntry *passcodeEntry(uint32_t uid, bool pending) const {
        const PasscodeEntry *e = answering(uid);
        return e && pending ? slot_.find(e->uid, true) : e;
    }

    static void startBackoff(PasscodeEntry &e, const KeybagCallbacks &cb) {
        const uint32_t wait = backoffSecondsForFailures(e.failedAttempts);
        e.blockedUntilSec = (wait > 0u && cb.nowSeconds) ? cb.nowSeconds(cb.ctx) + wait : 0u;
    }

    void recordFailureLocked(uint32_t uid, const KeybagCallbacks &cb) {
        PasscodeEntry *entry = slot_.find(uid, false);
        ++entry->failedAttempts;
        startBackoff(*entry, cb);
        SlotImage next = slot_;
        (void)storeLocked(cb, next);
        next.clear();
    }
};

}  // namespace unixnu::aks_keybag
