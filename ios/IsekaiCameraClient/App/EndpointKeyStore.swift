import Foundation

/// The device's long-lived Endpoint key.
///
/// The Rust core keeps it in a file in the app's own directory
/// (`Library/Application Support`), with its ID, key history and sealed next
/// key beside it (key continuity P8c). Before that the keychain held it; the
/// first `open()` moves that copy into the file -- so the app stays the
/// Endpoint it was -- and then removes it. Moving to a Secure Enclave key is a
/// later step and needs the FFI to accept a signer, since `p256` cannot sign
/// with an Enclave key (plan R7).
enum EndpointKeyStore {
    /// Open the Endpoint, making a key on first use, and answer with its ID.
    /// **Before anything that uses the key**, every time.
    ///
    /// The keychain copy is removed once the core has the key: after a
    /// rotation it would be a retired key, and moving it in again would bring
    /// back an Endpoint that cannot sign. A key already in the file is kept,
    /// so calling this again is safe.
    @discardableResult
    static func open() throws -> String {
        let legacy = try KeychainStore.string(for: KeychainStore.endpointKeyAccount)
        let opened = try openEndpoint(legacyPem: legacy)
        if legacy != nil {
            try KeychainStore.delete(for: KeychainStore.endpointKeyAccount)
        }
        return opened.endpointId
    }

    /// Forget the key and its key history, so the next connect mints a new
    /// identity. The camera server's capability is bound to the old Endpoint
    /// ID and stops matching.
    static func reset() throws {
        try KeychainStore.delete(for: KeychainStore.endpointKeyAccount)
        try forgetEndpoint()
    }
}
