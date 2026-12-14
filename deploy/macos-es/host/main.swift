// Aegis Sentinel ES host: asks macOS to install (activate) or remove
// (deactivate) the Endpoint Security system extension bundled in this app.
// macOS only accepts the request from an app in /Applications, signed with a
// Developer ID that holds com.apple.developer.system-extension.install, and
// the user still approves it in System Settings > Privacy & Security.
// See docs/MACOS_ENDPOINT_SECURITY.md.
import Foundation
import SystemExtensions

let extensionID = "com.aegissentinel.es"

final class Delegate: NSObject, OSSystemExtensionRequestDelegate {
    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties)
        -> OSSystemExtensionRequest.ReplacementAction {
        print("replacing version \(existing.bundleShortVersion) with \(ext.bundleShortVersion)")
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        print("waiting for approval in System Settings > Privacy & Security")
    }

    func request(_ request: OSSystemExtensionRequest,
                 didFinishWithResult result: OSSystemExtensionRequest.Result) {
        print(result == .completed ? "done" : "done after a restart")
        exit(0)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        print("failed: \(error.localizedDescription)")
        exit(1)
    }
}

let args = CommandLine.arguments
guard args.count == 2, args[1] == "activate" || args[1] == "deactivate" else {
    print("usage: aegis-sentinel-es activate|deactivate")
    exit(2)
}
let delegate = Delegate()
let request = args[1] == "activate"
    ? OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: extensionID,
                                                 queue: .main)
    : OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: extensionID,
                                                   queue: .main)
request.delegate = delegate
OSSystemExtensionManager.shared.submitRequest(request)
dispatchMain()
