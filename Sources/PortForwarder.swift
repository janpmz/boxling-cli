import Foundation
import Darwin
import Network

final class PortForwarder {
    let directory: URL
    let backend: String
    let queue = DispatchQueue(label: "mybox.port-forwarder")
    var config: PortConfiguration?
    var listeners: [Int: PortListener] = [:]
    var pendingListeners: [Int: PortListener] = [:]
    var pendingSince = Date()
    var failedRevision = ""
    var reported = ""
    var monitorStarted: TimeInterval?
    var targetNeedsVerification = true
    var lastMonitor: TimeInterval = -.infinity
    var lastHeartbeat: TimeInterval = -.infinity
    var status: PortStatus?
    var timer: DispatchSourceTimer?

    init(directory: URL, backend: String) { self.directory = directory; self.backend = backend }

    func report(_ current: PortConfiguration, error: String? = nil, targetRejected: Bool? = nil) {
        status = PortStatus(revision: current.revision, pid: getpid(), active: error == nil && !listeners.isEmpty,
                            error: error, targetRejected: targetRejected)
        writeHeartbeat(ProcessInfo.processInfo.systemUptime)
        reported = current.revision
    }

    func writeHeartbeat(_ now: TimeInterval) {
        guard var status else { return }
        status.heartbeat = now
        do {
            try writePortJSON(status, directory.appendingPathComponent("status.json"))
            lastHeartbeat = now
        } catch { note("Cannot report forwarding status: \(error)"); exit(1) }
    }

    func closeAll() {
        for listener in listeners.values { listener.close() }
        listeners.removeAll()
        for listener in pendingListeners.values { listener.close() }
        pendingListeners.removeAll()
    }

    func checkTarget(_ current: PortConfiguration) {
        monitorStarted = ProcessInfo.processInfo.systemUptime
        DispatchQueue.global().async { [self] in
            var failure: Error?
            do { try checkForwardingTarget(current, backend: backend) } catch { failure = error }
            let result = failure
            queue.async { [self] in
                monitorStarted = nil
                // Commands can remove mappings or replace the target during a
                // slow check. Its result must never reopen the previous ports.
                guard config?.revision == current.revision else { return }
                lastMonitor = ProcessInfo.processInfo.systemUptime
                do {
                    if let result { throw result }
                    if targetNeedsVerification {
                        pendingSince = Date()
                        for mapping in current.mappings where listeners[mapping.outside] == nil {
                            pendingListeners[mapping.outside] = try PortListener(mapping, config: current, backend: backend, queue: queue)
                        }
                        targetNeedsVerification = false
                        reported = ""
                        failedRevision = ""
                    }
                } catch {
                    closeAll()
                    let rejected = error is ForwardingTargetChanged
                    report(current, error: String(describing: error), targetRejected: rejected ? true : nil)
                    if rejected {
                        note("Port forwarding stopped: \(error)")
                        exit(1)
                    }
                    targetNeedsVerification = true
                }
            }
        }
    }

    func tick() {
        do {
            let next = try readPortConfiguration(directory)
            if next.revision != config?.revision {
                for listener in pendingListeners.values { listener.close() }
                pendingListeners.removeAll()
                if next.target != config?.target || next.created != config?.created { closeAll() }
                config = next
                reported = ""
                failedRevision = ""
                targetNeedsVerification = true
                lastMonitor = -.infinity
                if next.target == nil || next.mappings.isEmpty {
                    closeAll()
                    report(next)
                    exit(0)
                }
            }
            guard let current = config else { return }
            if !targetNeedsVerification && failedRevision != current.revision && reported != current.revision {
                let failure = pendingListeners.values.compactMap(\.failure).first
                    ?? (Date().timeIntervalSince(pendingSince) > 5 ? "The new outside ports did not become ready." : nil)
                if let failure {
                    for listener in pendingListeners.values { listener.close() }
                    pendingListeners.removeAll()
                    failedRevision = current.revision
                    report(current, error: failure)
                    if listeners.isEmpty { exit(1) }
                } else if pendingListeners.values.allSatisfy(\.ready) {
                    // Keep existing connections until all new listeners bind.
                    for (port, listener) in Array(listeners) where !current.mappings.contains(listener.mapping) {
                        listener.close()
                        listeners.removeValue(forKey: port)
                    }
                    listeners.merge(pendingListeners) { _, new in new }
                    pendingListeners.removeAll()
                    report(current)
                }
            }
            if let failure = listeners.values.compactMap(\.failure).first {
                closeAll()
                report(current, error: failure)
                exit(1)
            }
            let now = ProcessInfo.processInfo.systemUptime
            if now - lastHeartbeat >= 1, monitorStarted.map({ now - $0 < 4 }) ?? true {
                writeHeartbeat(now)
            }
            if monitorStarted == nil && now - lastMonitor >= 1 {
                checkTarget(current)
            }
        } catch {
            closeAll()
            if let config { report(config, error: String(describing: error)) }
            note("Port forwarding stopped: \(error)")
            exit(1)
        }
    }

    func run() throws -> Never {
        try checkPrivatePortDirectory(directory)
        let fd = open(directory.appendingPathComponent("runner.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw BoxError("Cannot open the forwarding lock.") }
        // A second startup must not replace the active helper or its status.
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { close(fd); exit(0) }
        signal(SIGHUP, SIG_IGN)
        signal(SIGPIPE, SIG_IGN)
        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(deadline: .now(), repeating: .milliseconds(100))
        source.setEventHandler { [self] in tick() }
        timer = source
        source.resume()
        dispatchMain()
    }
}

@main
struct PortForwarderMain {
    static func main() {
        do {
            let args = Array(CommandLine.arguments.dropFirst())
            guard [2, 3].contains(args.count), args[0].hasPrefix("/"), args[1].hasPrefix("/") else {
                throw BoxError("This helper is started by Boxling port commands.")
            }
            let parentWatch: DispatchSourceProcess?
            if args.count == 3 {
                guard let parent = pid_t(args[2]), parent > 1, getppid() == parent else { return }
                let watch = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .global())
                watch.setEventHandler { exit(0) }
                watch.resume()
                guard getppid() == parent else { return }
                parentWatch = watch
            } else { parentWatch = nil }
            defer { withExtendedLifetime(parentWatch) {} }
            try PortForwarder(directory: URL(fileURLWithPath: args[0]), backend: args[1]).run()
        } catch { note("mybox-port-forwarder: \(error)"); exit(1) }
    }
}
