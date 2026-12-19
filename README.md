# AppleKeyStoreState

AppleKeyStore state, key wrapping, soft screen-lock, and reference-key selector handling.

Used with `aks=1`.

Key wrapping is software: the device key derives from the identity the board returns through `native_aks_device_id`, and the board must return one. This is not hardware data protection.

On macOS builds (`XNU_TARGET_OS_OSX`), selectors `17`, `31`, and `35` return `kIOReturnNotFound` (`0xe00002f0`) for per-user bag handles (`< -3` except `AKSHandle.systemKeychain = -6`) while keeping the device state and configuration (`aks_get_configuration`, selector `31`, encoding `gp = 0` so `MKBDeviceGetGracePeriod` and Lock Screen settings succeed) on `-3..0` and `-6` (`DeviceHandle=6`, queried by `dasd` and `ProactiveSupport` for Class C unlock status), so `LocalAuthentication` verifies the login password through PAM/OpenDirectory without blocking Class C background tasks. Selectors `8` and `32` (`aks_lock_device`) latch a software screen-lock flag on device/system handles (`-3..0`, `-6`) without affecting key wrapping or state queries, so empty-passcode selector `9` (`MKBUnlockDevice(NULL, NULL)`) returns `kIOReturnNotPermitted` (`0xe00002e2`) and `loginwindow` shows the Lock Screen login UI on wake while non-empty passcode unlock clears the latch.

Selector `43` (`0x2b`, `aks_ref_key_*`, implemented in `NativeKeyStoreRefKey.h`) provides a canonical ASN.1 DER TLV/dict codec, key-class validation (rejecting `kKeyClassAkpu = 12` with `kIOReturnNotFound`), ACL evaluation (`"dacl"`, `"oe"`, `"od"`, `"odel"`, rejecting `"prp": true` and passcode/biometry constraints with `0xe007c008`, and rejecting asymmetric `kt != 0` with `0xe00002c7`), and all 8 symmetric ref-key operations (`"oc"`, `"oe"`, `"ow"`, `"od"`, `"ouw"`, `"ocwe"`, `"ocww"`, `"odel"`). Ref-key blobs (`'UXRK'`) and ciphertexts (`'UXRC'`) are encrypted and authenticated with `deviceKey()` + `wrapTag`/`wrapStream`. Selector `43` is enabled by default on iPadOS/iOS builds, disabled by default on macOS builds, and controllable via the `aks-refkey` boot-arg or weak `native_aks_ref_key_enabled()` hook.

`NativeKeyStoreIdentityFile.h` provides a reusable persistent Data-volume identity file safeguard for `/private/var/.unixnu-aks-identity-v1` (device binding, `VNODE_LOOKUP_NOFOLLOW_ANY`, regular root-owned `0600` single-link check, read-only auto-load by default).

Optional weak callbacks `native_aks_per_user_not_found`, `native_aks_soft_screen_lock`, `native_aks_ref_key_enabled`, and `native_aks_call_detail` allow board-level overrides and per-handle telemetry.

Run host tests with `python3 test_closed_boundary.py`.

Build and interface details: [documentation](https://unixnu.com/reference/components). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).
