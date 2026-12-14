import Foundation
import Darwin
import Network

// Each receive waits for the corresponding send. At most one 64 KiB buffer per
// direction is pending, even if a peer stops reading.
final class PortRelay {
    let incoming: NWConnection
    let outgoing: NWConnection
    let queue: DispatchQueue
    let finished: () -> Void
    let config: PortConfiguration
    let backend: String
    let port: Int
    var guest: GuestPortConnection?
    var tryingLoopback = false
    var closed = false
    var completedDirections = 0
    var connected = false
    var readIn = 0
    var readOut = 0

    func trace(_ message: String) {
        if ProcessInfo.processInfo.environment["MYBOX_TRACE"] == "1" { note(message + " in=\(readIn) out=\(readOut)") }
    }

    init(incoming: NWConnection, config: PortConfiguration, backend: String, port: Int, queue: DispatchQueue, finished: @escaping () -> Void) {
        self.incoming = incoming
        self.config = config
        self.backend = backend
        self.port = port
        self.outgoing = NWConnection(host: NWEndpoint.Host(config.target!.address), port: NWEndpoint.Port(rawValue: UInt16(port))!, using: .tcp)
        self.queue = queue
        self.finished = finished
    }

    func start(loopbackOnly: Bool) {
        incoming.stateUpdateHandler = { [weak self] state in
            if case .failed(let error) = state, let self {
                self.trace("incoming failure \(error)")
                if !self.connected { self.close() }
            }
        }
        if loopbackOnly {
            incoming.start(queue: queue)
            connectLoopback()
            return
        }
        outgoing.stateUpdateHandler = { [weak self] state in
            guard let self, !self.closed, !self.tryingLoopback else { return }
            switch state {
            case .ready:
                guard !self.connected else { return }
                self.connected = true
                self.trace("using box network port \(self.port)")
                self.copyToBox()
                self.copyFromBox()
            case .failed(let error):
                self.trace("outgoing failure \(error)")
                // A state change can precede delivery of buffered receive data.
                // Once connected, let the receive/send completions drain it.
                if !self.connected { self.connectLoopback() }
            case .waiting:
                if !self.connected { self.connectLoopback() }
            case .cancelled: self.trace("outgoing cancelled"); self.close()
            default: break
            }
        }
        incoming.start(queue: queue)
        outgoing.start(queue: queue)
        queue.asyncAfter(deadline: .now() + .milliseconds(300)) { [weak self] in
            if let self, !self.connected { self.connectLoopback() }
        }
    }

    func connectLoopback() {
        guard !closed, !connected, !tryingLoopback else { return }
        tryingLoopback = true
        outgoing.stateUpdateHandler = nil
        outgoing.cancel()
        // Check the target again before executing inside the box. No request bytes
        // were sent on the failed network connection, so this does not replay data.
        DispatchQueue.global().async { [self] in
            var failure: Error?
            do { try checkForwardingTarget(config, backend: backend) } catch { failure = error }
            let result = failure
            queue.async { [self] in
                guard !closed else { return }
                do {
                    if let result { throw result }
                    let connection = try GuestPortConnection(backend: backend, id: config.id, port: port, queue: queue)
                    guest = connection
                    connection.start { [weak self] error in
                        guard let self, !self.closed else { return }
                        if let error { self.trace("loopback connection failed: \(error)"); self.close(); return }
                        self.trace("using box loopback port \(self.port)")
                        self.connected = true
                        self.copyToBox()
                        self.copyFromBox()
                    }
                } catch { trace("loopback connection failed: \(error)"); close() }
            }
        }
    }

    func completeDirection() {
        completedDirections += 1
        if completedDirections == 2 { close() }
    }

    func copyToBox() {
        guard !closed else { return }
        incoming.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, error in
            guard let self, !self.closed else { return }
            self.readIn += data?.count ?? 0
            let ended = complete || error != nil
            let sent: (Error?) -> Void = { [weak self] error in
                guard let self, !self.closed else { return }
                if let error { self.trace("send failure \(error)"); self.close(); return }
                if ended { self.completeDirection() } else { self.copyToBox() }
            }
            if let guest = self.guest { guest.send(data, final: ended, completion: sent) }
            else {
                self.outgoing.send(content: data, contentContext: .defaultStream, isComplete: ended,
                                   completion: .contentProcessed { sent($0) })
            }
        }
    }

    func copyFromBox() {
        guard !closed else { return }
        let received: GuestPortConnection.Receive = { [weak self] data, complete, error in
            guard let self, !self.closed else { return }
            self.readOut += data?.count ?? 0
            let ended = complete || error != nil
            if let error { self.trace("read failure \(error)") }
            self.incoming.send(content: data, contentContext: .defaultStream, isComplete: ended,
                               completion: .contentProcessed { [weak self] error in
                guard let self, !self.closed else { return }
                if let error { self.trace("send failure \(error)"); self.close(); return }
                if ended { self.completeDirection() } else { self.copyFromBox() }
            })
        }
        if let guest { guest.receive(received) }
        else { outgoing.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, error in received(data, complete, error) } }
    }

    func close() {
        guard !closed else { return }
        trace("close \(completedDirections)")
        closed = true
        incoming.cancel()
        outgoing.cancel()
        guest?.cancel()
        finished()
    }
}

final class PortListener {
    let mapping: PortMapping
    let listener: NWListener
    var ready = false
    var failure: String?
    var relays: [UUID: PortRelay] = [:]

    init(_ mapping: PortMapping, config: PortConfiguration, backend: String, queue: DispatchQueue,
         loopbackOnly: Bool = false) throws {
        self.mapping = mapping
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: mapping.outside == 0 ? .any : NWEndpoint.Port(rawValue: UInt16(mapping.outside))!)
        parameters.allowLocalEndpointReuse = false
        listener = try NWListener(using: parameters)
        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready: self?.ready = true
            case .failed(let error):
                self?.failure = "Cannot listen on outside port \(mapping.outside): \(error)"
            case .waiting(let error) where self?.ready == true:
                self?.failure = "Outside port \(mapping.outside) stopped listening: \(error)"
            default: break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            guard let self, self.relays.count < 128 else { connection.cancel(); return }
            let id = UUID()
            let relay = PortRelay(incoming: connection, config: config, backend: backend, port: mapping.inside, queue: queue) { [weak self] in
                self?.relays.removeValue(forKey: id)
            }
            self.relays[id] = relay
            relay.start(loopbackOnly: loopbackOnly)
        }
        listener.start(queue: queue)
    }

    func close() {
        listener.cancel()
        for relay in Array(relays.values) { relay.close() }
    }
}

struct ForwardingCheckTimeout: Error, CustomStringConvertible {
    var description: String { "The container service did not answer. Forwarding is paused; retrying automatically." }
}

struct ForwardingTargetChanged: Error, CustomStringConvertible {
    var description: String { "The box stopped or its network identity changed. Forwarding stopped." }
}

// A timeout leaves the identity unknown. Keep ports closed until a later check
// confirms the same container, boot, and network; do not adopt a new target.
func checkForwardingTarget(_ config: PortConfiguration, backend: String) throws {
    guard let target = config.target else { return }
    let process = Process()
    process.executableURL = URL(fileURLWithPath: backend)
    process.arguments = ["inspect", config.id]
    process.standardInput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    let output = Pipe()
    let reader = output.fileHandleForReading
    defer { try? reader.close() }
    process.standardOutput = output
    try process.run()
    defer {
        if process.isRunning {
            process.terminate()
            Thread.sleep(forTimeInterval: 0.05)
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            process.waitUntilExit()
        }
    }
    let deadline = ProcessInfo.processInfo.systemUptime + 3

    // Drain stdout before waiting for exit. Large inspect replies can fill a
    // pipe and keep the child blocked in write until we read from it.
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 65536)
    var descriptor = pollfd(fd: reader.fileDescriptor, events: Int16(POLLIN), revents: 0)
    while true {
        let remaining = deadline - ProcessInfo.processInfo.systemUptime
        guard remaining > 0 else { throw ForwardingCheckTimeout() }
        let ready = poll(&descriptor, 1, Int32((remaining * 1000).rounded(.up)))
        if ready == 0 { throw ForwardingCheckTimeout() }
        if ready < 0 && errno == EINTR { continue }
        guard ready > 0 else { throw BoxError("Cannot read the box's network identity.") }
        let count = read(descriptor.fd, &buffer, buffer.count)
        if count == 0 { break }
        if count < 0 && errno == EINTR { continue }
        guard count > 0 else { throw BoxError("Cannot read the box's network identity.") }
        data.append(contentsOf: buffer.prefix(count))
    }
    while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline { Thread.sleep(forTimeInterval: 0.02) }
    guard !process.isRunning else { throw ForwardingCheckTimeout() }
    guard process.terminationStatus == 0,
          let items = try JSONSerialization.jsonObject(with: data) as? [[String: Any]],
          items.count == 1, let item = items.first,
          let configuration = item["configuration"] as? [String: Any],
          let status = item["status"] as? [String: Any], let state = status["state"] as? String else {
        throw BoxError("Cannot read the box's network identity from the container service.")
    }
    guard item["id"] as? String == config.id, configuration["creationDate"] as? String == config.created,
          (configuration["labels"] as? [String: String])?["io.github.janpmz.my-container-box.managed"] == "true",
          state != "stopped" else {
        throw ForwardingTargetChanged()
    }
    guard state == "running", let started = status["startedDate"] as? String,
          let networks = status["networks"] as? [[String: Any]], !networks.isEmpty,
          let network = networks[0]["network"] as? String,
          let address = (networks[0]["ipv4Address"] as? String)?.split(separator: "/").first else {
        throw BoxError("The container service has not reported the box's running network yet.")
    }
    guard started == target.started, networks.count == 1, network == "mybox-net-" + String(config.id.dropFirst(6)),
          address == target.address else {
        throw ForwardingTargetChanged()
    }
}
