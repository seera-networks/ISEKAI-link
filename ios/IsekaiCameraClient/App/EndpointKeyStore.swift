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
        try keepOutOfBackups()
        let legacy = try KeychainStore.string(for: KeychainStore.endpointKeyAccount)
        let opened = try openEndpoint(legacyPem: legacy)
        if legacy != nil {
            try KeychainStore.delete(for: KeychainStore.endpointKeyAccount)
        }
        return opened.endpointId
    }

    /// Keep the directory the core keeps the key in out of iCloud and
    /// computer backups -- with everything in it, files made later included.
    ///
    /// The Keychain item it replaces was `...ThisDeviceOnly`; a key restored
    /// to another phone would put one Endpoint on two devices, and a backup
    /// would carry its signing key. A new phone signs in and pairs as a new
    /// device, as on Android (`data_extraction_rules.xml`). Set before the
    /// key is written, so it is never in a backup at all.
    private static func keepOutOfBackups() throws {
        // The core's `config_dir()` on iOS.
        var dir = try FileManager.default
            .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            .appendingPathComponent("ISEKAI link", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try dir.setResourceValues(values)
    }

    /// Forget the key and its key history, so the next connect mints a new
    /// identity. The camera server's capability is bound to the old Endpoint
    /// ID and stops matching.
    static func reset() throws {
        try KeychainStore.delete(for: KeychainStore.endpointKeyAccount)
        try forgetEndpoint()
    }
}
