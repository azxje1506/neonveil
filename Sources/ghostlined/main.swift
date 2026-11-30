import Foundation
import Darwin
import GhostlineCore

// ghostlined — Ghostline's privileged service (runs as root via launchd).
//
//   ghostlined            run the service
//   ghostlined --restore  restore saved DNS / proxy settings and exit
//   ghostlined --version

setvbuf(stdout, nil, _IOLBF, 0)
signal(SIGPIPE, SIG_IGN)

let args = CommandLine.arguments
if args.contains("--version") {
    print(GhostlineVersion)
    exit(0)
}

guard getuid() == 0 else {
    FileHandle.standardError.write("ghostlined must run as root (it is normally started by launchd)\n".data(using: .utf8)!)
    exit(1)
}

let daemon = Daemon()

if args.contains("--restore") {
    daemon.restoreOnly()
    print("NeonVeil: network settings restored")
    exit(0)
}

Log.info("ghostlined \(GhostlineVersion) starting (pid \(getpid()))")
daemon.boot()

let ipc = IPCServer(daemon: daemon)
do {
    try ipc.start()
} catch {
    Log.error("cannot start IPC: \(error)")
    daemon.shutdown()
    exit(1)
}

var signalSources: [DispatchSourceSignal] = []
for sig in [SIGTERM, SIGINT, SIGHUP] {
    signal(sig, SIG_IGN)
    let src = DispatchSource.makeSignalSource(signal: sig, queue: DispatchQueue.global())
    src.setEventHandler {
        Log.info("signal \(sig) — restoring network settings and exiting")
        daemon.shutdown()
        exit(0)
    }
    src.resume()
    signalSources.append(src)
}

dispatchMain()
