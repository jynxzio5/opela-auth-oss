import Foundation

/// Minimal Swift example demonstrating how to use the OnpClient in iOS apps or tweak menus.
class LicenseManager {
    static let shared = LicenseManager()
    
    private let client = OnpClient.sharedClient()
    
    func authenticate(licenseKey: String, completion: @escaping (Bool, String?) -> Void) {
        guard let gatewayURL = URL(string: "wss://auth.example.com/ws") else {
            completion(false, "Invalid Gateway URL")
            return
        }
        
        // 1. Connect and perform cryptographic handshake
        client.connect(to: gatewayURL) { [weak self] success, error in
            guard success else {
                completion(false, error ?? "Handshake failed")
                return
            }
            
            // 2. Register listener for decrypted responses from gateway
            self?.client.onMessageReceived { opcode, payload in
                if opcode == ONP_OP_AUTH_RESULT {
                    if let responseString = String(data: payload, encoding: .utf8) {
                        print("[ONP Swift] Received auth response: \(responseString)")
                        completion(true, nil)
                    }
                }
            }
            
            // 3. Send encrypted authentication token frame (Opcode 0x0010)
            let authPayload = "{\"key\":\"\(licenseKey)\"}".data(using: .utf8) ?? Data()
            self?.client.sendOpcode(UInt16(ONP_OP_AUTH_TOKEN), payload: authPayload) { sendError in
                if let sendError = sendError {
                    completion(false, sendError.localizedDescription)
                }
            }
        }
    }
}
