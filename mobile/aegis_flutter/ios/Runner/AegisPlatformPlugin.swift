import AVFoundation
import Flutter
import LocalAuthentication
import Security
import UIKit

/// AEGIS-X iOS Swift native bridge (AX-803 to AX-809).
///
/// Implements only OS-supported iOS capabilities:
/// - In-app privacy blur shield on app switcher / backgrounding (AX-806)
/// - LocalAuthentication step-up factor (AX-809)
/// - Keychain encrypted key storage (AX-808)
/// - Honest PlatformCapabilityMatrix reporting iOS limits (AX-807)
/// - MODEL_UNAVAILABLE until ONNX Runtime iOS pod & verified .onnx files exist (AX-803)
public class AegisPlatformPlugin: NSObject, FlutterPlugin {
    private var privacyOverlayView: UIVisualEffectView?
    private var screenProtectionEnabled: Bool = true
    private let keychainService = "com.aegisx.security.keys"

    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(
            name: "com.aegisx.security/platform",
            binaryMessenger: registrar.messenger()
        )
        let instance = AegisPlatformPlugin()
        registrar.addMethodCallDelegate(instance, channel: channel)
        instance.registerLifecycleObservers()
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "getPlatformCapabilities":
            result(getCapabilities())
        case "setScreenProtection":
            let args = call.arguments as? [String: Any]
            screenProtectionEnabled = (args?["enabled"] as? Bool) ?? true
            result(true)
        case "authenticateStepUp":
            let args = call.arguments as? [String: Any]
            let reason = (args?["localizedReason"] as? String) ?? "Confirm identity for sensitive action"
            authenticateLocalAuth(reason: reason, result: result)
        case "storeSecretKey":
            guard let args = call.arguments as? [String: Any],
                  let keyId = args["keyId"] as? String,
                  let b64 = args["base64Key"] as? String else {
                result(FlutterError(code: "INVALID_ARGS", message: "keyId and base64Key required", details: nil))
                return
            }
            storeKeychainSecret(keyId: keyId, base64Key: b64)
            result(nil)
        case "readSecretKey":
            guard let args = call.arguments as? [String: Any],
                  let keyId = args["keyId"] as? String else {
                result(FlutterError(code: "INVALID_ARGS", message: "keyId required", details: nil))
                return
            }
            result(readKeychainSecret(keyId: keyId))
        case "deleteSecretKey":
            if let args = call.arguments as? [String: Any],
               let keyId = args["keyId"] as? String {
                deleteKeychainSecret(keyId: keyId)
            }
            result(nil)
        case "runOnDeviceInference":
            let args = call.arguments as? [String: Any]
            let modelId = (args?["modelId"] as? String) ?? "unknown"
            DispatchQueue.global(qos: .userInitiated).async {
                DispatchQueue.main.async {
                    result([
                        "available": false,
                        "status": "MODEL_UNAVAILABLE",
                        "score": NSNull(),
                        "modelVersion": "unavailable",
                        "message": "On-device ONNX runtime/checkpoint not packaged for \(modelId)."
                    ])
                }
            }
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private func getCapabilities() -> [String: String] {
        let micStatus = AVAudioSession.sharedInstance().recordPermission
        let micAvailability = (micStatus == .granted) ? "available" : "limited"

        let authContext = LAContext()
        var authError: NSError?
        let canBio = authContext.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError)

        return [
            "platformName": "iOS \(UIDevice.current.systemVersion)",
            "screenProtection": "limited", // In-app app-switcher blur & capture observation only
            "tapjackingProtection": "available", // iOS isolates third-party app overlays natively
            "foregroundMicrophoneCapture": micAvailability,
            "osBiometricStepUp": canBio ? "available" : "unavailable",
            "globalMicControl": "unavailable",
            "crossAppOverlayRemoval": "unavailable",
            "smsOtpHarvesting": "unavailable"
        ]
    }

    private func authenticateLocalAuth(reason: String, result: @escaping FlutterResult) {
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            result([
                "status": "HARDWARE_UNAVAILABLE",
                "factorType": "ios_local_authentication",
                "message": authError?.localizedDescription ?? "LocalAuthentication unavailable."
            ])
            return
        }

        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, evalError in
            DispatchQueue.main.async {
                if success {
                    result([
                        "status": "APPROVED",
                        "factorType": "ios_local_authentication",
                        "message": "LocalAuthentication succeeded."
                    ])
                    return
                }
                let nsErr = evalError as NSError?
                let mapped: String
                switch nsErr?.code {
                case LAError.userCancel.rawValue, LAError.systemCancel.rawValue, LAError.appCancel.rawValue:
                    mapped = "CANCELLED"
                case LAError.biometryLockout.rawValue:
                    mapped = "LOCKED_OUT"
                case LAError.biometryNotAvailable.rawValue, LAError.passcodeNotSet.rawValue:
                    mapped = "HARDWARE_UNAVAILABLE"
                default:
                    mapped = "FAILED"
                }
                result([
                    "status": mapped,
                    "factorType": "ios_local_authentication",
                    "message": nsErr?.localizedDescription ?? "Authentication failed."
                ])
            }
        }
    }

    private func storeKeychainSecret(keyId: String, base64Key: String) {
        guard let data = base64Key.data(using: .utf8) else { return }
        deleteKeychainSecret(keyId: keyId)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keyId,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        SecItemAdd(query as CFDictionary, nil)
    }

    private func readKeychainSecret(keyId: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keyId,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func deleteKeychainSecret(keyId: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keyId
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func registerLifecycleObservers() {
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleWillResignActive),
            name: UIApplication.willResignActiveNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleDidBecomeActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )
    }

    @objc private func handleWillResignActive() {
        guard screenProtectionEnabled,
              let window = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene })
                .flatMap({ $0.windows })
                .first(where: { $0.isKeyWindow }) else { return }
        if privacyOverlayView == nil {
            let blur = UIVisualEffectView(effect: UIBlurEffect(style: .systemUltraThinMaterial))
            blur.frame = window.bounds
            blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            window.addSubview(blur)
            privacyOverlayView = blur
        }
    }

    @objc private func handleDidBecomeActive() {
        privacyOverlayView?.removeFromSuperview()
        privacyOverlayView = nil
    }
}
