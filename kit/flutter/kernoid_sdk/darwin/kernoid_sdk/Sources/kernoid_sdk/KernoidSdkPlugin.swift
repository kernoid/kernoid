// SPDX-License-Identifier: MIT
// What the login needs of Apple's systems: the window that shows kernoid's login page and hands the callback back
// (ASWebAuthenticationSession), and the Keychain.

import AuthenticationServices
import Security

#if os(iOS)
    import Flutter
    import UIKit
#else
    import AppKit
    import FlutterMacOS
#endif

public class KernoidSdkPlugin: NSObject, FlutterPlugin, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    public static func register(with registrar: FlutterPluginRegistrar) {
        #if os(iOS)
            let messenger = registrar.messenger()
        #else
            let messenger = registrar.messenger
        #endif
        let channel = FlutterMethodChannel(name: "dev.kernoid.sdk", binaryMessenger: messenger)
        registrar.addMethodCallDelegate(KernoidSdkPlugin(), channel: channel)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let arguments = call.arguments as? [String: Any] ?? [:]
        switch call.method {
        case "authenticate":
            guard let url = url(arguments), let scheme = arguments["scheme"] as? String else {
                return result(FlutterError(code: "login", message: "no URL or scheme given", details: nil))
            }
            authenticate(url, scheme: scheme, isPrivate: arguments["private"] as? Bool ?? false, result: result)
        case "cancel":
            session?.cancel()
            result(nil)
        case "open":
            guard let url = url(arguments) else {
                return result(FlutterError(code: "open", message: "no URL given", details: nil))
            }
            open(url, result: result)
        case "read", "write", "delete":
            guard let key = arguments["key"] as? String else {
                return result(FlutterError(code: "key_store", message: "no key given", details: nil))
            }
            let value = arguments["value"] as? String
            let method = call.method
            // The Keychain may ask the person: not on the main thread. One at a time, in order.
            Self.keychain.async {
                let answer = Self.keep(method, key: key, value: value)
                DispatchQueue.main.async { result(answer) }
            }
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private func url(_ arguments: [String: Any]) -> URL? {
        (arguments["url"] as? String).flatMap(URL.init(string:))
    }

    // MARK: The login window

    private func authenticate(_ url: URL, scheme: String, isPrivate: Bool, result: @escaping FlutterResult) {
        session?.cancel()
        var own: ASWebAuthenticationSession?
        let session = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme) { [weak self] callback, error in
            DispatchQueue.main.async {
                if self?.session === own { self?.session = nil }
                own = nil
                if let callback = callback {
                    result(callback.absoluteString)
                } else if let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin {
                    result(nil)
                } else {
                    let message = error?.localizedDescription ?? "the login window failed"
                    result(FlutterError(code: "login", message: message, details: nil))
                }
            }
        }
        own = session
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = isPrivate
        self.session = session
        // Its end is told to the handler above, also when it cannot start.
        session.start()
    }

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        #if os(iOS)
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            let scene = scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
            return scene?.windows.first { $0.isKeyWindow } ?? scene?.windows.first ?? ASPresentationAnchor()
        #else
            return NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first ?? ASPresentationAnchor()
        #endif
    }

    private func open(_ url: URL, result: @escaping FlutterResult) {
        let done = { (opened: Bool) in
            result(opened ? nil : FlutterError(code: "open", message: "no browser was opened", details: nil))
        }
        #if os(iOS)
            UIApplication.shared.open(url, options: [:], completionHandler: done)
        #else
            done(NSWorkspace.shared.open(url))
        #endif
    }

    // MARK: The Keychain

    private static let keychain = DispatchQueue(label: "dev.kernoid.sdk.keychain")

    /// What is kept under a key of this app. On macOS in the login keychain – the data protection keychain would need
    /// the entitlement of a signing team. On iOS on this device only, readable after the first unlock.
    private static func item(_ key: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "\(Bundle.main.bundleIdentifier ?? "app").kernoid_sdk",
            kSecAttrAccount: key,
        ]
    }

    private static func keep(_ method: String, key: String, value: String?) -> Any? {
        var item = self.item(key)
        var status: OSStatus
        switch method {
        case "read":
            item[kSecReturnData] = true
            item[kSecMatchLimit] = kSecMatchLimitOne
            var found: CFTypeRef?
            status = SecItemCopyMatching(item as CFDictionary, &found)
            if status == errSecSuccess, let data = found as? Data { return String(data: data, encoding: .utf8) }
        case "write":
            let data = Data((value ?? "").utf8)
            status = SecItemUpdate(item as CFDictionary, [kSecValueData: data] as CFDictionary)
            if status == errSecItemNotFound {
                item[kSecValueData] = data
                #if os(iOS)
                    item[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                #endif
                status = SecItemAdd(item as CFDictionary, nil)
                if status == errSecSuccess { return nil }
            }
        default:
            status = SecItemDelete(item as CFDictionary)
        }
        if status == errSecSuccess || (status == errSecItemNotFound && method != "write") { return nil }
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
        return FlutterError(code: "key_store", message: "the Keychain: \(message)", details: nil)
    }
}
