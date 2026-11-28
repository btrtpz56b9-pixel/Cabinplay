import Foundation
import CryptoKit
import Security

/// Persist passwords in Keychain when available; an entitlement fallback stays in process memory.
enum WiFiCredentials {
    // Some sideloading signatures cannot access Keychain. Keep only the current process's
    // Wi-Fi password in memory in that case; never write a plaintext fallback to defaults.
    private static let temporaryLock = NSLock()
    private static var temporaryPasswords: [String: String] = [:]

    static func isTemporary(for ssid: String) -> Bool {
        temporaryLock.lock(); defer { temporaryLock.unlock() }
        return temporaryPasswords[ssid] != nil
    }

    static let temporaryNotice = CWL("当前签名无法访问钥匙串（-34018）。密码仅在本次 App 运行期间保留，App 重新启动后需重新输入。若要长期保存，请使用具有钥匙串访问权限的有效签名重新安装。")

    static func savedMessage(for ssid: String) -> String {
        isTemporary(for: ssid) ? temporaryNotice : CWL("Wi-Fi 密码已保存到 Keychain")
    }

    private static func query(_ ssid: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "local.tds.carkit.wifi",
         kSecAttrAccount as String: ssid]
    }
    static func password(for ssid: String) throws -> String? {
        guard !ssid.isEmpty else { return nil }
        temporaryLock.lock()
        let temporary = temporaryPasswords[ssid]
        temporaryLock.unlock()
        if let temporary { return temporary }
        var lookup = query(ssid); lookup[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data,
              let password = String(data: data, encoding: .utf8) else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        return password
    }
    static func save(_ password: String, for ssid: String) throws {
        let attributes: [String: Any] = [kSecValueData as String: Data(password.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        var status = SecItemUpdate(query(ssid) as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query(ssid).merging(attributes) { _, value in value } as CFDictionary, nil)
        }
        guard status == errSecSuccess || status == errSecMissingEntitlement else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        temporaryLock.lock(); defer { temporaryLock.unlock() }
        if status == errSecMissingEntitlement { temporaryPasswords[ssid] = password }
        else { temporaryPasswords.removeValue(forKey: ssid) }
    }
    static func forget(_ ssid: String) throws {
        let status = SecItemDelete(query(ssid) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        temporaryLock.lock(); defer { temporaryLock.unlock() }
        temporaryPasswords.removeValue(forKey: ssid)
    }
}

/// Persistent receiver key, independent of the accessory certificate identity.
///
/// 自签/无描述文件安装的包通常拿不到钥匙串（SecItemAdd 返回 -34018 或
/// errSecMissingEntitlement）。原来这里直接 throw，会让
/// `NativeReceiver.start` 报「AirPlay 身份创建失败」，接收器根本起不来、本地 CarPlay
/// 页一片空白。这里改成：钥匙串可用就照旧；不可用则退回"UserDefaults 里存种子"的模式，
/// 保证 deviceID / pk 在多次启动之间不变（系统按 pk 给这台"车"记账，一变就得重新配对）。
final class AirPlayCredentials {
    let signingKey: Curve25519.Signing.PrivateKey
    let identifier: String

    private static let fallbackKeyDefaultsKey = "receiverAirPlayFallbackKey"
    private static let fallbackIDDefaultsKey = "receiverAirPlayFallbackID"
    private static let fallbackControllersDefaultsKey = "receiverAirPlayFallbackControllers"
    private static let lock = NSLock()

    private func pairingQuery(_ identifier: String) -> [String: Any] {
        let account = SHA256.hash(data: Data(identifier.utf8)).map { String(format: "%02x", $0) }.joined()
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "local.tds.carkit.controllers", kSecAttrAccount as String: account]
    }
    func controller(_ identifier: String) throws -> Curve25519.Signing.PublicKey? {
        var query = pairingQuery(identifier); query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let data = result as? Data else { throw ProtocolError.malformed(CWL("已配对控制端的密钥无效")) }
            return try Curve25519.Signing.PublicKey(rawRepresentation: data)
        }
        if status == errSecItemNotFound || Self.keychainUnavailable(status) {
            guard let raw = Self.fallbackController(identifier) else { return nil }
            return try Curve25519.Signing.PublicKey(rawRepresentation: raw)
        }
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
    func saveController(_ identifier: String, key: Data) throws {
        if let existing = try controller(identifier) {
            guard existing.rawRepresentation == key else { throw ProtocolError.malformed(CWL("已配对控制端的密钥发生变化")) }
            return
        }
        var item = pairingQuery(identifier); item[kSecValueData as String] = key
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecSuccess { return }
        guard Self.keychainUnavailable(status) else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        Self.setFallbackController(identifier, key)
    }
    init() throws {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "local.tds.carkit.airplay", kSecAttrAccount as String: "identity"]
        var lookup = query; lookup[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &result)
        if status == errSecSuccess, let data = result as? Data {
            let values = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            guard let key = values?["key"] as? Data, let id = values?["id"] as? String else { throw ProtocolError.malformed(CWL("已存储的 AirPlay 身份无效")) }
            signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: key); identifier = id
            return
        }
        // 走到这里：钥匙串不可用（-34018 / errSecMissingEntitlement）或还没有身份。
        if let stored = Self.fallbackIdentity() {
            signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: stored.key); identifier = stored.id
            return
        }
        let key = Curve25519.Signing.PrivateKey()
        let id = UUID().uuidString
        signingKey = key; identifier = id
        Self.storeFallbackIdentity(key: key.rawRepresentation, id: id)
        // 钥匙串要是真能用，顺手写一份；失败也无所谓，上面的兜底已经生效。
        let data = try PropertyListSerialization.data(fromPropertyList: ["key": key.rawRepresentation, "id": id], format: .binary, options: 0)
        var item = query; item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        _ = SecItemAdd(item as CFDictionary, nil)
    }

    // MARK: - Keychain 不可用时的兜底

    /// -34018（errSecMissingEntitlement）以及模拟器/无描述文件安装常见的拒绝都按"不可用"处理。
    static func keychainUnavailable(_ status: OSStatus) -> Bool {
        status == errSecMissingEntitlement || status == -34018 || status == errSecNotAvailable
    }

    private static func fallbackIdentity() -> (key: Data, id: String)? {
        lock.lock(); defer { lock.unlock() }
        let defaults = UserDefaults.standard
        guard let keyString = defaults.string(forKey: fallbackKeyDefaultsKey),
              let keyData = Data(base64Encoded: keyString),
              let id = defaults.string(forKey: fallbackIDDefaultsKey) else { return nil }
        return (keyData, id)
    }

    private static func storeFallbackIdentity(key: Data, id: String) {
        lock.lock(); defer { lock.unlock() }
        let defaults = UserDefaults.standard
        defaults.set(key.base64EncodedString(), forKey: fallbackKeyDefaultsKey)
        defaults.set(id, forKey: fallbackIDDefaultsKey)
    }

    private static func fallbackController(_ identifier: String) -> Data? {
        lock.lock(); defer { lock.unlock() }
        let map = UserDefaults.standard.dictionary(forKey: fallbackControllersDefaultsKey) as? [String: String]
        return map?[identifier].flatMap { Data(base64Encoded: $0) }
    }

    private static func setFallbackController(_ identifier: String, _ key: Data) {
        lock.lock(); defer { lock.unlock() }
        var map = (UserDefaults.standard.dictionary(forKey: fallbackControllersDefaultsKey) as? [String: String]) ?? [:]
        map[identifier] = key.base64EncodedString()
        UserDefaults.standard.set(map, forKey: fallbackControllersDefaultsKey)
    }
}
