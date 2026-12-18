import Foundation
import CryptoKit
import os
#if canImport(DeviceCheck)
import DeviceCheck
#endif

private let ffiLog = Logger(subsystem: "ai.synheart.auth", category: "SynheartFFI")

/// Hard cap on how long `synheart_native_get_attestation` blocks waiting for
/// App Attest to resolve. App Attest normally returns an error rather than
/// hanging, but `generateKey`/`attestKey` are network-backed and can stall on
/// a degraded connection or an unresponsive attestation service. Bounding the
/// wait keeps a stalled call from parking the calling thread indefinitely so
/// registration can fail fast and fall back / retry.
private let attestationTimeoutSeconds = 30

/// Reference-counted result holder shared with the detached attestation Task.
///
/// A class (not an `UnsafeMutablePointer`) so it stays alive as long as the
/// Task closure retains it. If the bounded wait below times out and the caller
/// returns, the Task may still complete and write its result — into a
/// still-alive object that nobody reads, rather than freed memory.
private final class AttestationResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: (Data, String)?
    private var failure: AttestationFailureReason = .unknown

    func set(_ v: (Data, String)?) {
        lock.lock(); defer { lock.unlock() }
        value = v
    }

    func fail(_ reason: AttestationFailureReason) {
        lock.lock(); defer { lock.unlock() }
        value = nil
        failure = reason
    }

    func get() -> (Data, String)? {
        lock.lock(); defer { lock.unlock() }
        return value
    }

    func failureReason() -> AttestationFailureReason {
        lock.lock(); defer { lock.unlock() }
        return failure
    }
}

/// Why App Attest produced no attestation, as the `reason` token the native
/// runtime reads from `synheart_native_get_attestation`'s result.
///
/// Returning NULL instead loses the reason: the runtime can only read a NULL
/// result as a broken crypto callback and reports `CRYPTO`, not retryable, so
/// a transient App Attest stall leaves the device unregistered for the whole
/// session. An empty blob with a reason is reported as
/// `ATTESTATION_UNAVAILABLE`, retryable for `timeout` and `transient`.
enum AttestationFailureReason: String {
    /// The bounded wait expired before App Attest answered.
    case timeout
    /// App Attest failed now and may succeed on a later attempt.
    case transient
    /// This device or build can never attest (no App Attest support, the
    /// Simulator). The runtime stops asking.
    case unsupported
    /// The request itself was wrong; retrying will not help.
    case misconfigured
    /// No reason known. The runtime treats it as not retryable.
    case unknown

    /// The reason for an error thrown by `DCAppAttestService`.
    static func from(_ error: Error) -> AttestationFailureReason {
        #if canImport(DeviceCheck)
        if let dc = error as? DCError {
            switch dc.code {
            case .featureUnsupported:
                return .unsupported
            case .invalidInput:
                return .misconfigured
            // The key was discarded and the next attempt makes a new one;
            // unknownSystemFailure and serverUnavailable are Apple-side and
            // clear on their own.
            case .invalidKey, .unknownSystemFailure, .serverUnavailable:
                return .transient
            @unknown default:
                return .transient
            }
        }
        #endif
        return .transient
    }
}

/// The `synheart_native_get_attestation` result for an attestation that could
/// not be produced: no blob, and the reason for the runtime.
func attestationFailureJSON(_ reason: AttestationFailureReason) -> String {
    "{\"format\":\"apple-app-attest\",\"blob\":\"\",\"reason\":\"\(reason.rawValue)\"}"
}

/// C-ABI exports consumed by the native runtime's FFI bridge.
///
/// Dart resolves these via `DynamicLibrary.process()` and hands the function
/// pointers to the runtime through `synheart_core_sdk_set_crypto_callbacks`.
/// The runtime then calls them directly — no Dart trampoline in the hot path.
///
/// Return contracts (the runtime frees returned `char *` with the
/// system free, equivalent to `CString::from_raw`):
/// - `generate_key` → JSON `{"x":"<b64url>","y":"<b64url>"}`
/// - `sign_bytes`   → base64url(raw 64-byte r||s) — the runtime FFI
///   bridge expects compact form, then converts to DER before sending
///   to the server.
/// - `get_attestation` → JSON `{"format":"apple-app-attest","blob":"<b64>"}`;
///   when no attestation could be made, an empty `blob` and a `reason`
///   (`timeout`, `transient`, `unsupported`, `misconfigured`, `unknown`). Null
///   only for invalid arguments.
/// - `key_exists`, `delete_key` → i32 (1/0 for exists, 0=ok / nonzero=err for delete)

// MARK: - Secure Enclave key store (CryptoKit-backed)
//
// CryptoKit's `SecureEnclave.P256.Signing.PrivateKey` provides first-class
// support for digest signing (`signature(for: SHA256Digest)`) and produces a
// raw 64-byte r||s signature. SecKey on Secure Enclave does not always honour
// the `.ecdsaSignatureDigest*` algorithm reliably (only Message-mode is in
// Apple's documented support matrix). The runtime passes us a precomputed
// `client_data_hash`, so we need digest signing — hence CryptoKit.
//
// The key is opaque from outside the enclave. We persist its
// `dataRepresentation` (an encrypted handle valid only on this device) in the
// generic-password keychain class, keyed by deviceId.

private let ffiKeyService = "ai.synheart.auth.fficrypto"
private let ffiAppAttestKeyIdService = "ai.synheart.auth.fficrypto.appattest"
/// Key-agreement keys live under their own service, so a signing load never
/// finds one and an agreement load never finds a signing key.
private let ffiAgreementKeyService = "ai.synheart.auth.fficrypto.agreement"

/// Suffix of the alias the runtime asks to use for P-256 key agreement
/// (`<device_id>.space.agreement`). Every other alias is a signing key.
let agreementAliasSuffix = ".space.agreement"

/// Whether `alias` names a key-agreement key rather than a signing key.
func isAgreementAlias(_ alias: String) -> Bool {
    alias.hasSuffix(agreementAliasSuffix)
}

private func ffiKeychainQuery(service: String, deviceId: String) -> [String: Any] {
    return [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: deviceId,
    ]
}

// MARK: - Keychain reads: absent vs. unavailable
//
// Every C callback here can express only two outcomes — a pointer or NULL, a
// 1 or a 0 — and the runtime reads the negative one as "no such item": NULL
// from `secure_load` means "fresh install, mint a new storage master key";
// 0 from `key_exists` during identity restore means "the platform key is
// gone, this device is unregistered". Collapsing a *failed* read (device
// still locked before first unlock, `securityd` not ready right after boot)
// into that negative is what turned a transient Keychain state into a
// re-minted master key over the existing one, or a re-registration under a
// fresh identity. So reads are classified into three outcomes first, and
// only genuine absence crosses the boundary as the negative.

enum KeychainReadOutcome: Equatable {
    case found(Data)
    case absent
    case unavailable(OSStatus)
}

/// Bounded retry budget for a transiently unavailable Keychain. Total wait is
/// ~1.5 s (100 + 200 + 400 + 800 ms): short enough to hold the runtime mutex
/// during `set_storage_callbacks` / `set_crypto_callbacks` without tripping a
/// launch watchdog, long enough to ride out the unlock transition and the
/// occasional `errSecNotAvailable` right after boot.
let keychainReadMaxAttempts = 5
private let keychainReadInitialBackoffMicros: UInt32 = 100_000

func keychainReadOnce(_ query: [String: Any]) -> KeychainReadOutcome {
    var q = query
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: AnyObject?
    let status = SecItemCopyMatching(q as CFDictionary, &item)
    if status == errSecItemNotFound { return .absent }
    guard status == errSecSuccess, let data = item as? Data else {
        return .unavailable(status)
    }
    return .found(data)
}

/// Statuses worth waiting on: the item may well exist, the store just cannot
/// serve it right now. Anything else (bad params, entitlement, decode) is
/// reported immediately.
func keychainStatusIsTransient(_ status: OSStatus) -> Bool {
    switch status {
    case errSecInteractionNotAllowed,  // device locked / before first unlock
         errSecNotAvailable,           // securityd not ready
         errSecIO:
        return true
    default:
        return false
    }
}

/// `keychainReadOnce` with a bounded backoff on transient failures. Never
/// converts a failure into `.absent`. `what` names the caller in the log.
func keychainReadWithRetry(_ query: [String: Any], what: String) -> KeychainReadOutcome {
    var backoff = keychainReadInitialBackoffMicros
    for attempt in 1...keychainReadMaxAttempts {
        let outcome = keychainReadOnce(query)
        guard case .unavailable(let status) = outcome,
              keychainStatusIsTransient(status),
              attempt < keychainReadMaxAttempts else {
            return outcome
        }
        ffiLog.error("[SynheartFFI] \(what, privacy: .public): Keychain transiently unavailable (OSStatus \(status, privacy: .public)), retry \(attempt, privacy: .public)/\(keychainReadMaxAttempts - 1, privacy: .public)")
        usleep(backoff)
        backoff *= 2
    }
    // Unreachable: the loop returns on its last iteration.
    return .absent
}

/// The Secure Enclave key for `deviceId`, or nil when there is none.
///
/// A Keychain that cannot be read right now also yields nil — `key_exists`
/// and `sign_bytes` have no way to say "try again" — but only after the
/// bounded retry above, and with the status logged, so a locked-device
/// launch no longer reads silently as "no key" and re-registers the device.
private func loadEnclaveKey(deviceId: String) -> SecureEnclave.P256.Signing.PrivateKey? {
    switch keychainReadWithRetry(ffiKeychainQuery(service: ffiKeyService, deviceId: deviceId), what: "enclave key") {
    case .found(let data):
        return try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
    case .absent:
        return nil
    case .unavailable(let status):
        ffiLog.error("[SynheartFFI] enclave key for id=\(deviceId, privacy: .private(mask: .hash)): Keychain unavailable (OSStatus \(status, privacy: .public)) after \(keychainReadMaxAttempts, privacy: .public) attempts — reporting no key, which the runtime cannot tell from absent")
        return nil
    }
}

private func storeEnclaveKey(_ key: SecureEnclave.P256.Signing.PrivateKey, deviceId: String) -> Bool {
    SecItemDelete(ffiKeychainQuery(service: ffiKeyService, deviceId: deviceId) as CFDictionary)
    var attrs = ffiKeychainQuery(service: ffiKeyService, deviceId: deviceId)
    attrs[kSecValueData as String] = key.dataRepresentation
    attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
}

private func deleteEnclaveKey(deviceId: String) -> Bool {
    let s = SecItemDelete(ffiKeychainQuery(service: ffiKeyService, deviceId: deviceId) as CFDictionary)
    return s == errSecSuccess || s == errSecItemNotFound
}

/// The Secure Enclave key-agreement key for `alias`, or nil when there is none
/// (or the Keychain cannot be read after the bounded retry, logged).
private func loadAgreementKey(alias: String) -> SecureEnclave.P256.KeyAgreement.PrivateKey? {
    switch keychainReadWithRetry(ffiKeychainQuery(service: ffiAgreementKeyService, deviceId: alias), what: "agreement key") {
    case .found(let data):
        return try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: data)
    case .absent:
        return nil
    case .unavailable(let status):
        ffiLog.error("[SynheartFFI] agreement key for id=\(alias, privacy: .private(mask: .hash)): Keychain unavailable (OSStatus \(status, privacy: .public)) after \(keychainReadMaxAttempts, privacy: .public) attempts — reporting no key")
        return nil
    }
}

private func storeAgreementKey(_ key: SecureEnclave.P256.KeyAgreement.PrivateKey, alias: String) -> Bool {
    SecItemDelete(ffiKeychainQuery(service: ffiAgreementKeyService, deviceId: alias) as CFDictionary)
    var attrs = ffiKeychainQuery(service: ffiAgreementKeyService, deviceId: alias)
    attrs[kSecValueData as String] = key.dataRepresentation
    attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
}

private func deleteAgreementKey(alias: String) -> Bool {
    let s = SecItemDelete(ffiKeychainQuery(service: ffiAgreementKeyService, deviceId: alias) as CFDictionary)
    return s == errSecSuccess || s == errSecItemNotFound
}

/// The peer's public key from an uncompressed P-256 point (65 bytes, `0x04`
/// first), or nil when it is not one or is not on the curve.
func agreementPeerKey(_ bytes: Data) -> P256.KeyAgreement.PublicKey? {
    guard bytes.count == 65, bytes.first == 0x04 else { return nil }
    return try? P256.KeyAgreement.PublicKey(x963Representation: bytes)
}

/// Copies an ECDH shared secret (the 32-byte x coordinate) into `out`.
/// False when it is not 32 bytes.
func writeSharedSecret(_ secret: SharedSecret, to out: UnsafeMutablePointer<UInt8>) -> Bool {
    secret.withUnsafeBytes { raw -> Bool in
        guard raw.count == 32, let base = raw.baseAddress else { return false }
        out.update(from: base.assumingMemoryBound(to: UInt8.self), count: 32)
        return true
    }
}

/// Rule 2 / 4: persist a stable App Attest keyId per device_id so every
/// `get_attestation` call reuses the same credential (avoiding both per-call
/// regeneration against Apple's quota and any risk of switching identities
/// between callbacks within one registration flow).
private func loadAppAttestKeyId(deviceId: String) -> String? {
    guard case .found(let data) = keychainReadWithRetry(
        ffiKeychainQuery(service: ffiAppAttestKeyIdService, deviceId: deviceId), what: "app-attest key id"
    ) else { return nil }
    return String(data: data, encoding: .utf8)
}

private func storeAppAttestKeyId(_ keyId: String, deviceId: String) -> Bool {
    SecItemDelete(ffiKeychainQuery(service: ffiAppAttestKeyIdService, deviceId: deviceId) as CFDictionary)
    var attrs = ffiKeychainQuery(service: ffiAppAttestKeyIdService, deviceId: deviceId)
    attrs[kSecValueData as String] = Data(keyId.utf8)
    attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
}

private func deleteAppAttestKeyId(deviceId: String) -> Bool {
    let s = SecItemDelete(ffiKeychainQuery(service: ffiAppAttestKeyIdService, deviceId: deviceId) as CFDictionary)
    return s == errSecSuccess || s == errSecItemNotFound
}

private func cString(_ s: String) -> UnsafeMutablePointer<CChar>? {
    return strdup(s)
}

private func base64Url(_ data: Data) -> String {
    var s = data.base64EncodedString()
    s = s.replacingOccurrences(of: "+", with: "-")
    s = s.replacingOccurrences(of: "/", with: "_")
    s = s.trimmingCharacters(in: CharacterSet(charactersIn: "="))
    return s
}

/// X9.62 uncompressed (0x04 ‖ X32 ‖ Y32) → (X, Y) base64url strings.
private func splitUncompressedPoint(_ data: Data) -> (String, String)? {
    guard data.count == 65, data[0] == 0x04 else { return nil }
    let x = data.subdata(in: 1..<33)
    let y = data.subdata(in: 33..<65)
    return (base64Url(x), base64Url(y))
}

// MARK: - FFI exports

@_cdecl("synheart_native_generate_key")
public func synheart_native_generate_key(_ deviceId: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? {
    guard let deviceId, let id = String(validatingUTF8: deviceId) else { return nil }
    if isAgreementAlias(id) { return generateAgreementKey(alias: id) }
    do {
        // Rule 1: load-or-create. If an SE key already exists for this
        // device_id we reuse it so every callback (generate_key, sign_bytes)
        // within one registration flow operates on the identical credential.
        let key: SecureEnclave.P256.Signing.PrivateKey
        if let existing = loadEnclaveKey(deviceId: id) {
            key = existing
        } else {
            let fresh = try SecureEnclave.P256.Signing.PrivateKey()
            guard storeEnclaveKey(fresh, deviceId: id) else {
                ffiLog.error("[SynheartFFI] generate_key: keychain store failed for id=\(id, privacy: .private(mask: .hash))")
                return nil
            }
            key = fresh
        }
        let pub = key.publicKey.x963Representation
        guard let (x, y) = splitUncompressedPoint(pub) else { return nil }
        let json = "{\"x\":\"\(x)\",\"y\":\"\(y)\"}"
        return cString(json)
    } catch {
        ffiLog.error("[SynheartFFI] generate_key: SE keygen failed: \(error.localizedDescription, privacy: .private)")
        return nil
    }
}

/// `generate_key` for a `*.space.agreement` alias: a Secure Enclave
/// key-agreement key, load-or-create like the signing keys.
private func generateAgreementKey(alias: String) -> UnsafeMutablePointer<CChar>? {
    do {
        let key: SecureEnclave.P256.KeyAgreement.PrivateKey
        if let existing = loadAgreementKey(alias: alias) {
            key = existing
        } else {
            let fresh = try SecureEnclave.P256.KeyAgreement.PrivateKey()
            guard storeAgreementKey(fresh, alias: alias) else {
                ffiLog.error("[SynheartFFI] generate_key: keychain store failed for agreement id=\(alias, privacy: .private(mask: .hash))")
                return nil
            }
            key = fresh
        }
        guard let (x, y) = splitUncompressedPoint(key.publicKey.x963Representation) else { return nil }
        return cString("{\"x\":\"\(x)\",\"y\":\"\(y)\"}")
    } catch {
        ffiLog.error("[SynheartFFI] generate_key: SE agreement keygen failed: \(error.localizedDescription, privacy: .private)")
        return nil
    }
}

/// P-256 ECDH for space sharing (`synheart_core_sdk_set_key_agreement_callback`).
///
/// Agrees between the Secure Enclave key under `alias` (a `*.space.agreement`
/// key from `generate_key`) and `peer`, an uncompressed P-256 point (65 bytes,
/// `0x04` first), and writes the 32-byte shared secret (the x coordinate) to
/// `out`. Returns 0 on success, 1 on any failure: a peer that is not a valid
/// point, no such key, or the enclave refusing. The private key never leaves
/// the enclave.
@_cdecl("synheart_native_key_agreement")
public func synheart_native_key_agreement(
    _ alias: UnsafePointer<CChar>?,
    _ peer: UnsafePointer<UInt8>?,
    _ peerLen: Int,
    _ out: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    guard let alias, let id = String(validatingUTF8: alias),
          let peer, let out else { return 1 }
    guard let peerKey = agreementPeerKey(Data(bytes: peer, count: peerLen)) else {
        ffiLog.error("[SynheartFFI] key_agreement: peer is not an uncompressed P-256 point (len=\(peerLen, privacy: .public))")
        return 1
    }
    guard let key = loadAgreementKey(alias: id) else {
        ffiLog.error("[SynheartFFI] key_agreement: no agreement key for id=\(id, privacy: .private(mask: .hash))")
        return 1
    }
    do {
        let secret = try key.sharedSecretFromKeyAgreement(with: peerKey)
        return writeSharedSecret(secret, to: out) ? 0 : 1
    } catch {
        ffiLog.error("[SynheartFFI] key_agreement: SE agreement failed: \(error.localizedDescription, privacy: .private)")
        return 1
    }
}

@_cdecl("synheart_native_sign_bytes")
public func synheart_native_sign_bytes(
    _ deviceId: UnsafePointer<CChar>?,
    _ data: UnsafePointer<UInt8>?,
    _ dataLen: Int
) -> UnsafeMutablePointer<CChar>? {
    guard let deviceId, let id = String(validatingUTF8: deviceId),
          let data, dataLen > 0 else { return nil }
    guard let key = loadEnclaveKey(deviceId: id) else {
        ffiLog.error("[SynheartFFI] sign: no SE key for id=\(id, privacy: .private(mask: .hash))")
        return nil
    }
    do {
        // The runtime passes raw signing input (variable length). Hash it
        // with SHA-256 first, matching the software_bridge behaviour, then
        // sign the resulting digest with the Secure Enclave key.
        let inputData = Data(bytes: data, count: dataLen)
        let digest = SHA256.hash(data: inputData)
        let sig = try key.signature(for: digest)
        // The runtime FFI bridge expects raw 64-byte r||s (compact),
        // then converts to DER itself before sending to the server.
        return cString(base64Url(sig.rawRepresentation))
    } catch {
        ffiLog.error("[SynheartFFI] sign: SE sign failed: \(error.localizedDescription, privacy: .private)")
        return nil
    }
}

@_cdecl("synheart_native_get_attestation")
public func synheart_native_get_attestation(
    _ deviceId: UnsafePointer<CChar>?,
    _ challengeHash: UnsafePointer<UInt8>?,
    _ challengeHashLen: Int
) -> UnsafeMutablePointer<CChar>? {
    guard let deviceId, let id = String(validatingUTF8: deviceId),
          let challengeHash, challengeHashLen > 0 else { return nil }
    let clientDataHash = Data(bytes: challengeHash, count: challengeHashLen)

    #if canImport(DeviceCheck) && !targetEnvironment(simulator)
    guard DCAppAttestService.shared.isSupported else {
        return cString(attestationFailureJSON(.unsupported))
    }
    // Rule 2 / 4: reuse a single App Attest keyId per device_id. Generate one
    // on first call and persist it in Keychain at once, so a failed
    // attestation retries with the same key instead of asking Apple for a new
    // one each time (Apple rate-limits key generation). Only a key Apple
    // reports invalid is discarded. Task.detached keeps the async
    // DCAppAttestService calls off this caller thread so the
    // DispatchSemaphore wait can't starve the cooperative pool.
    let cachedKeyId = loadAppAttestKeyId(deviceId: id)
    let semaphore = DispatchSemaphore(value: 0)
    let box = AttestationResultBox()
    Task.detached(priority: .userInitiated) {
        defer { semaphore.signal() }
        do {
            let keyId: String
            if let existing = cachedKeyId {
                keyId = existing
            } else {
                keyId = try await DCAppAttestService.shared.generateKey()
                _ = storeAppAttestKeyId(keyId, deviceId: id)
            }
            let att = try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash)
            box.set((att, keyId))
        } catch let error as DCError where error.code == .invalidKey {
            // The key can no longer be used; the next attempt generates one.
            _ = deleteAppAttestKeyId(deviceId: id)
            ffiLog.error("[SynheartFFI] get_attestation: App Attest key invalid (DCError \(error.code.rawValue, privacy: .public)) — discarded, a new key is generated next time")
            box.fail(.transient)
        } catch {
            // Without this the registration only sees a missing attestation
            // and the reason is lost.
            let code = (error as? DCError).map { "DCError \($0.code.rawValue)" } ?? "\(type(of: error))"
            ffiLog.error("[SynheartFFI] get_attestation: App Attest failed (\(code, privacy: .public)): \(error.localizedDescription, privacy: .public)")
            box.fail(AttestationFailureReason.from(error))
        }
    }
    // Bounded wait: a stalled App Attest call must not park this thread forever
    // (see attestationTimeoutSeconds). On timeout we abandon the wait and return
    // nil; the detached Task keeps a strong reference to `box`, so a late write
    // is harmless.
    guard semaphore.wait(timeout: .now() + .seconds(attestationTimeoutSeconds)) == .success else {
        ffiLog.error("[SynheartFFI] get_attestation: App Attest timed out after \(attestationTimeoutSeconds, privacy: .public)s — reporting timeout")
        return cString(attestationFailureJSON(.timeout))
    }
    guard let (blob, _) = box.get() else {
        return cString(attestationFailureJSON(box.failureReason()))
    }
    let json = "{\"format\":\"apple-app-attest\",\"blob\":\"\(blob.base64EncodedString())\"}"
    return cString(json)
    #else
    return cString(attestationFailureJSON(.unsupported))
    #endif
}

@_cdecl("synheart_native_key_exists")
public func synheart_native_key_exists(_ deviceId: UnsafePointer<CChar>?) -> Int32 {
    guard let deviceId, let id = String(validatingUTF8: deviceId) else { return 0 }
    if isAgreementAlias(id) { return loadAgreementKey(alias: id) != nil ? 1 : 0 }
    return loadEnclaveKey(deviceId: id) != nil ? 1 : 0
}

@_cdecl("synheart_native_delete_key")
public func synheart_native_delete_key(_ deviceId: UnsafePointer<CChar>?) -> Int32 {
    guard let deviceId, let id = String(validatingUTF8: deviceId) else { return 1 }
    if isAgreementAlias(id) { return deleteAgreementKey(alias: id) ? 0 : 1 }
    // Rule 4: clear BOTH persisted mappings so the next registration for this
    // device_id starts clean. The App Attest key itself cannot be revoked via
    // the Apple API, but dropping the cached keyId means we won't try to
    // reuse it (and we'll generate a fresh one on the next attestation).
    let seOk = deleteEnclaveKey(deviceId: id)
    let aaOk = deleteAppAttestKeyId(deviceId: id)
    return (seOk && aaOk) ? 0 : 1
}

// MARK: - Secure Storage FFI
//
// Backs `synheart_core_set_storage_callbacks` so the runtime can persist
// consent tokens, device records, and other state across app restarts.
// Keys are stored as Keychain generic-password items, scoped by `service`
// (a C string the core provides, e.g. "consent_tokens") and `key` (account).

@_cdecl("synheart_native_secure_store")
public func synheart_native_secure_store(
    _ service: UnsafePointer<CChar>?,
    _ key: UnsafePointer<CChar>?,
    _ value: UnsafePointer<CChar>?
) -> Int32 {
    guard let service, let key, let value,
          let svc = String(validatingUTF8: service),
          let k = String(validatingUTF8: key),
          let v = String(validatingUTF8: value) else { return 1 }
    let q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: svc,
        kSecAttrAccount as String: k,
    ]
    SecItemDelete(q as CFDictionary)
    var attrs = q
    attrs[kSecValueData as String] = Data(v.utf8)
    attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    let status = SecItemAdd(attrs as CFDictionary, nil)
    if status != errSecSuccess {
        ffiLog.error("[SynheartFFI] secure_store failed status=\(status, privacy: .public) service=\(svc, privacy: .public)")
        return 1
    }
    return 0
}

@_cdecl("synheart_native_secure_load")
public func synheart_native_secure_load(
    _ service: UnsafePointer<CChar>?,
    _ key: UnsafePointer<CChar>?
) -> UnsafeMutablePointer<CChar>? {
    guard let service, let key,
          let svc = String(validatingUTF8: service),
          let k = String(validatingUTF8: key) else { return nil }
    let q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: svc,
        kSecAttrAccount as String: k,
    ]
    // NULL ONLY for a genuinely absent item. The C signature has no error
    // channel, so a Keychain that still cannot be read after the bounded retry
    // ALSO returns NULL. On a runtime >= 0.31.1 the provisioning marker turns
    // that into ERR_SECURE_STORAGE_UNAVAILABLE (retryable) instead of a
    // re-minted storage master key; on an older runtime the re-mint — which
    // orphans every blob sealed so far — remains (SDK-CONTRACT-CHANGES §4.4).
    switch keychainReadWithRetry(q, what: "secure_load(\(svc))") {
    case .found(let data):
        guard let s = String(data: data, encoding: .utf8) else {
            // The item exists but is not the UTF-8 the runtime wrote. Not
            // absent — reporting it as such would re-mint over a real, if
            // unreadable, key.
            ffiLog.error("[SynheartFFI] secure_load(\(svc, privacy: .public), \(k, privacy: .private(mask: .hash))): item is not UTF-8 — returning NULL, which the runtime cannot tell from absent")
            return nil
        }
        return cString(s)
    case .absent:
        return nil
    case .unavailable(let status):
        ffiLog.error("[SynheartFFI] secure_load(\(svc, privacy: .public), \(k, privacy: .private(mask: .hash))): Keychain unavailable (OSStatus \(status, privacy: .public)) after \(keychainReadMaxAttempts, privacy: .public) attempts — returning NULL, which the runtime cannot tell from absent")
        return nil
    }
}

@_cdecl("synheart_native_secure_delete")
public func synheart_native_secure_delete(
    _ service: UnsafePointer<CChar>?,
    _ key: UnsafePointer<CChar>?
) -> Int32 {
    guard let service, let key,
          let svc = String(validatingUTF8: service),
          let k = String(validatingUTF8: key) else { return 1 }
    let q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: svc,
        kSecAttrAccount as String: k,
    ]
    let status = SecItemDelete(q as CFDictionary)
    return (status == errSecSuccess || status == errSecItemNotFound) ? 0 : 1
}

/// Anchor references to prevent the linker from dead-stripping the @_cdecl
/// symbols when this package is linked into a host app as a static library.
/// The Flutter plugin (or any FFI consumer) should touch `all` during its
/// registration path to keep the symbols live for `DynamicLibrary.process()`
/// lookups at runtime.
public enum SynheartNativeCryptoAnchor {
    public static let all: [Any] = [
        synheart_native_generate_key,
        synheart_native_sign_bytes,
        synheart_native_get_attestation,
        synheart_native_key_exists,
        synheart_native_delete_key,
        synheart_native_key_agreement,
        synheart_native_secure_store,
        synheart_native_secure_load,
        synheart_native_secure_delete,
    ]
}
