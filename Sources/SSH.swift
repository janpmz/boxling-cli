import Darwin
import Foundation

func validSSHPublicKey(_ value: String) -> Bool {
    let prefix = "ssh-ed25519 "
    guard value.hasPrefix(prefix), value.utf8.count == prefix.utf8.count + 68,
          let decoded = Data(base64Encoded: String(value.dropFirst(prefix.count))), decoded.count == 51 else { return false }
    let header = Data([0, 0, 0, 11]) + Data("ssh-ed25519".utf8) + Data([0, 0, 0, 32])
    return decoded.starts(with: header)
}

extension Backend {
    // The listener and its connections live inside this approved worker. The
    // broker also terminates the worker if its macOS client disappears.
    func serveSSH(_ name: String, publicKey: String) throws {
        let id = try ready(name, progress: note)
        let record = try managed(name)
        var configuration = try record.freshPortConfiguration([])
        configuration.target = try record.forwardingTarget()
        let process = Process()
        let input = Pipe(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = ["exec", "--interactive", "--user", "0", id, "/bin/bash", "-c", guestSSH, "boxling-ssh", publicKey]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.standardError
        try process.run()
        try input.fileHandleForReading.close()
        try output.fileHandleForWriting.close()
        defer {
            try? input.fileHandleForWriting.close()
            for _ in 0..<40 where process.isRunning { Thread.sleep(forTimeInterval: 0.05) }
            if process.isRunning { process.terminate() }
        }

        let boot = output.fileHandleForReading
        var line = Data()
        while line.count < 128, let byte = try boot.read(upToCount: 1), !byte.isEmpty, byte[0] != 10 {
            line.append(byte)
        }
        let fields = String(decoding: line, as: UTF8.self).split(separator: " ", maxSplits: 1)
        guard fields.count == 2, let port = Int(fields[0]), (1024...65535).contains(port),
              validSSHPublicKey(String(fields[1])), process.isRunning else {
            throw BoxError("The SSH server in the box did not start.")
        }
        let queue = DispatchQueue(label: "boxling.ssh-forwarding")
        let listener = try queue.sync {
            try PortListener(PortMapping(inside: port, outside: 0), config: configuration,
                             backend: executable, queue: queue, loopbackOnly: true)
        }
        defer { queue.sync { listener.close() } }
        let deadline = ProcessInfo.processInfo.systemUptime + 5
        while !queue.sync(execute: { listener.ready }) {
            if let error = queue.sync(execute: { listener.failure }) { throw BoxError(error) }
            guard ProcessInfo.processInfo.systemUptime < deadline, process.isRunning else {
                throw BoxError("The SSH port on the Mac did not become available.")
            }
            Thread.sleep(forTimeInterval: 0.025)
        }
        guard let macPort = queue.sync(execute: { listener.listener.port?.rawValue }), macPort > 0 else {
            throw BoxError("Boxling could not allocate a local SSH port.")
        }
        print("SSH \(macPort) \(fields[1])")
        fflush(stdout)
        var client = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
        while process.isRunning {
            if let error = queue.sync(execute: { listener.failure }) { throw BoxError(error) }
            let events = poll(&client, 1, 200)
            if events < 0 && errno == EINTR { continue }
            guard events >= 0 else { throw BoxError("Cannot monitor the Boxling SSH connection.") }
            if events > 0 { return }
        }
    }
}

private let guestSSH = #"""
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
install -d -m 0755 /run/sshd
session=$(mktemp -d /run/boxling-ssh.XXXXXX)
chmod 0755 "$session"
child=
policy=/usr/sbin/policy-rc.d
temporary_policy=
cleanup() {
    if [[ -n "$child" ]]; then kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true; fi
    remove_policy
    rm -rf -- "$session"
}
remove_policy() {
    if [[ -n "$temporary_policy" ]]; then
        if [[ "$policy" -ef "$temporary_policy" ]]; then rm -f -- "$policy"; fi
        rm -f -- "$temporary_policy"
        temporary_policy=
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
exec 9>/run/boxling-ssh.lock
flock -n 9 || { echo 'SSH is already enabled for this box.' >&2; exit 1; }
if [[ ! -x /usr/sbin/sshd || ! -x /usr/bin/setfacl ]]; then
    echo 'Installing the SSH server inside the box…' >&2
    # Prevent Debian's package scripts from starting the default SSH service.
    temporary_policy=$(mktemp /usr/sbin/.boxling-policy.XXXXXX)
    printf '#!/bin/sh\nexit 101\n' > "$temporary_policy"
    chmod 0755 "$temporary_policy"
    ln -- "$temporary_policy" "$policy" 2>/dev/null || true
    apt-get -o Acquire::Retries=2 update >&2
    DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install openssh-server acl >&2
    remove_policy
fi
user=boxling-ssh
if ! id "$user" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$user"
    cat > /home/boxling-ssh/.bash_profile <<'PROFILE'
if [[ -f ~/.profile ]]; then . ~/.profile; fi
if [[ $- == *i* ]]; then cd /workspace; fi
PROFILE
    chown "$user:$user" /home/boxling-ssh/.bash_profile
fi
test -d /workspace && test ! -L /workspace
setfacl -R -P -m "u:$user:rwX" /workspace
find -P /workspace -type d -exec setfacl -m "d:u:$user:rwx" -- {} +
printf '%s\n' "$1" > "$session/authorized_keys"
chmod 0644 "$session/authorized_keys"
ssh-keygen -q -t ed25519 -N '' -f "$session/host_key"
port=$(perl -MIO::Socket::INET -e 'my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", Listen => 1) or die $!; print $s->sockport')
cat > "$session/sshd_config" <<CONFIG
ListenAddress 127.0.0.1:$port
HostKey $session/host_key
PidFile $session/sshd.pid
AuthorizedKeysFile $session/authorized_keys
AllowUsers $user
PermitRootLogin no
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
AllowTcpForwarding local
AllowAgentForwarding no
X11Forwarding no
Subsystem sftp internal-sftp
CONFIG
/usr/sbin/sshd -t -f "$session/sshd_config"
/usr/sbin/sshd -D -e -f "$session/sshd_config" </dev/null >/dev/null 9>&- &
child=$!
sleep 0.2
kill -0 "$child"
printf '%s %s\n' "$port" "$(cut -d ' ' -f 1,2 "$session/host_key.pub")"
# Closing the Mac connection closes this pipe and runs the cleanup trap.
read -r _ || true
"""#
