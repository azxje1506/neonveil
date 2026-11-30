import Foundation
import GhostlineCore

/// Installs / removes the root service (ghostlined) via launchd, asking for an admin password once.
enum DaemonInstaller {
    static var isInstalled: Bool {
        let fm = FileManager.default
        return fm.fileExists(atPath: GhostlinePaths.helperBinary) && fm.fileExists(atPath: GhostlinePaths.daemonPlist)
    }

    static var bundledHelper: String? {
        let candidates = [
            Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/ghostlined").path,
            Bundle.main.resourceURL?.appendingPathComponent("ghostlined").path,
            // `swift run` during development: next to the app binary
            Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("ghostlined").path,
        ].compactMap { $0 }
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    static var installScript: String? {
        let candidates = [
            Bundle.main.resourceURL?.appendingPathComponent("install.sh").path,
            Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("install.sh").path,
        ].compactMap { $0 }
        return candidates.first { FileManager.default.fileExists(atPath: $0) }
    }

    private static func shQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func appleScriptQuote(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    /// Runs a shell command as root through the standard macOS admin prompt.
    static func runPrivileged(_ command: String, prompt: String) async throws -> String {
        let script = "do shell script \(appleScriptQuote(command)) with prompt \(appleScriptQuote(prompt)) with administrator privileges"
        return try await Task.detached(priority: .userInitiated) {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script]
            let out = Pipe()
            let err = Pipe()
            p.standardOutput = out
            p.standardError = err
            try p.run()
            let o = out.fileHandleForReading.readDataToEndOfFile()
            let e = err.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            if p.terminationStatus != 0 {
                let msg = String(decoding: e, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                throw IPCError(msg.contains("-128") ? "cancelled" : msg)
            }
            return String(decoding: o, as: UTF8.self)
        }.value
    }

    static func install() async throws {
        guard let helper = bundledHelper else { throw IPCError("ghostlined binary not found inside the app bundle") }
        guard let script = installScript else { throw IPCError("install.sh not found inside the app bundle") }
        let uid = getuid()
        let cmd = "/bin/sh \(shQuote(script)) install \(shQuote(helper)) \(uid)"
        _ = try await runPrivileged(cmd, prompt: "NeonVeil needs to install its network service (DNS, proxy, DPI).")
    }

    static func uninstall() async throws {
        guard let script = installScript else { throw IPCError("install.sh not found inside the app bundle") }
        let cmd = "/bin/sh \(shQuote(script)) uninstall"
        _ = try await runPrivileged(cmd, prompt: "NeonVeil will remove its network service and restore your DNS settings.")
    }

    /// Emergency: restore DNS even if the service is broken.
    static func emergencyRestore() async throws {
        let restore = shQuote(GhostlinePaths.restoreScript)
        let cmd = "if [ -x \(restore) ]; then \(restore); else " +
            "/usr/sbin/networksetup -listallnetworkservices | tail -n +2 | grep -v '^\\*' | " +
            "while IFS= read -r s; do /usr/sbin/networksetup -setdnsservers \"$s\" Empty; done; fi; " +
            "/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder; echo ok"
        _ = try await runPrivileged(cmd, prompt: "NeonVeil will restore your original DNS settings.")
    }
}
