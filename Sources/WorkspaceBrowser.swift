import Foundation

// This worker serves one box, for the lifetime of one approved connection.
// Request paths are always /workspace paths; host paths never come from requests.
private let browserDirectoryCheck = """
set -eu
cd -P -- "$1"
if [ "$PWD" != "$1" ]; then
    printf '%s\n' 'Choose a real folder inside /workspace, not a symlink.' >&2
    exit 1
fi
"""

private func browserList(_ path: String, id: String, backend: Backend) throws -> WorkspaceFolderListing {
    let path = try WorkspacePaths.absolute(path)
    let script = browserDirectoryCheck + "\nexec find . -mindepth 1 -maxdepth 1 -printf '%f\\0%y\\0%s\\0%T@\\0%m\\0'"
    let data = try backend.run(["exec", id, "/bin/sh", "-c", script, "mybox-files", path], capture: true, inheritInput: false)
    guard data.count < WorkspaceFileStream.maximumMessageBytes / 2 else {
        throw WorkspaceFileError("This folder contains too many entries to display.")
    }
    let fields = data.split(separator: 0, omittingEmptySubsequences: false)
    guard fields.last?.isEmpty == true, (fields.count - 1) % 5 == 0 else { throw WorkspaceFileError("Cannot read the folder listing.") }
    var entries: [WorkspaceFileEntry] = []
    var skippedNames = 0
    entries.reserveCapacity((fields.count - 1) / 5)
    for index in stride(from: 0, to: fields.count - 1, by: 5) {
        // Linux filenames can contain arbitrary bytes. Substituting replacement
        // characters could make a file operation target a different item.
        guard let filename = String(validating: fields[index], as: UTF8.self) else {
            skippedNames += 1
            continue
        }
        let name = try WorkspacePaths.name(filename)
        guard let bytes = Int64(String(decoding: fields[index + 2], as: UTF8.self)), bytes >= 0,
              let modified = Double(String(decoding: fields[index + 3], as: UTF8.self)), modified.isFinite,
              let mode = Int(String(decoding: fields[index + 4], as: UTF8.self), radix: 8) else { throw WorkspaceFileError("Invalid file metadata.") }
        let type = String(decoding: fields[index + 1], as: UTF8.self)
        let kind = type == "d" ? "folder" : type == "f" ? "file" : type == "l" ? "link" : "other"
        entries.append(WorkspaceFileEntry(path: path + "/" + name, kind: kind, bytes: bytes, modified: modified, permissions: mode & 0o777))
    }
    return WorkspaceFolderListing(entries: entries, skippedNames: skippedNames)
}

private func browserUpload(_ source: URL, name: String, directory: String, id: String, backend: Backend) throws {
    let check = browserDirectoryCheck + """

    if [ -e "$2" ] || [ -L "$2" ]; then
        printf '%s\n' 'An item with this name already exists. Nothing was replaced.' >&2
        exit 1
    fi
    """
    _ = try backend.run(["exec", id, "/bin/sh", "-c", check, "mybox-files", directory, name], capture: true, inheritInput: false)
    let temporary = "/tmp/mybox-files-" + UUID().uuidString
    _ = try backend.run(["exec", id, "/bin/mkdir", "-m", "700", "--", temporary], capture: true, inheritInput: false)
    defer { _ = try? backend.run(["exec", id, "/bin/rm", "-rf", "--", temporary], capture: true, inheritInput: false) }
    _ = try backend.run(["cp", source.path, id + ":" + temporary + "/payload"], capture: true, inheritInput: false)
    let move = check + """

    mv -T --no-clobber -- "$3" "$2"
    if [ -e "$3" ] || [ -L "$3" ]; then
        printf '%s\n' 'An item with this name already exists. Nothing was replaced.' >&2
        exit 1
    fi
    """
    _ = try backend.run(["exec", id, "/bin/sh", "-c", move, "mybox-files", directory, name, temporary + "/payload"], capture: true, inheritInput: false)
}

private func browserMove(_ path: String, into directory: String, id: String, backend: Backend) throws {
    let destination = try WorkspacePaths.absolute(directory)
    let parent = (path as NSString).deletingLastPathComponent
    let name = try WorkspacePaths.name((path as NSString).lastPathComponent)
    guard path != "/workspace", destination != parent, destination != path, !destination.hasPrefix(path + "/") else {
        throw WorkspaceFileError("Choose a different destination outside the selected item.")
    }
    let script = #"""
    set -eu
    parent=$(printf '%b.' "$1")
    target=$(printf '%b.' "$2")
    name=$(printf '%b.' "$3")
    parent=${parent%.}
    target=${target%.}
    name=${name%.}
    cd -P -- "$parent"
    [ "$PWD" = "$parent" ] || { echo 'Choose a real source folder inside /workspace.' >&2; exit 1; }
    exec 3<.
    cd -P -- "$target"
    [ "$PWD" = "$target" ] || { echo 'Choose a real destination inside /workspace.' >&2; exit 1; }
    source="/proc/self/fd/3/$name"
    /bin/mv -T --no-clobber -- "$source" "./$name"
    if [ -e "$source" ] || [ -L "$source" ]; then
        echo 'An item with this name already exists in the destination.' >&2
        exit 1
    fi
    """#
    let arguments = [parent, destination, name].map { value in
        value.utf8.map { String(format: "\\0%03o", Int($0)) }.joined()
    }
    _ = try backend.run(["exec", id, "/bin/sh", "-c", script, "mybox-files-move"] + arguments, capture: true, inheritInput: false)
}

private func browserDelete(_ value: String, id: String, backend: Backend) throws {
    let path = try WorkspacePaths.absolute(value)
    guard path != "/workspace" else { throw WorkspaceFileError("The workspace folder itself cannot be deleted.") }
    let parent = (path as NSString).deletingLastPathComponent
    let name = try WorkspacePaths.name((path as NSString).lastPathComponent)
    // Anchor the operation to the physical parent directory. rm unlinks a
    // selected symlink rather than following it, and won't cross mount points.
    // Foundation Process normalizes Unicode arguments on macOS. Transport
    // UTF-8 as ASCII octal escapes so Linux receives the exact selected name.
    func encoded(_ argument: String) -> String {
        argument.utf8.map { String(format: "\\0%03o", Int($0)) }.joined()
    }
    let decode = """
    mybox_delete_parent=$(printf '%b.' "$1")
    mybox_delete_name=$(printf '%b.' "$2")
    set -- "${mybox_delete_parent%.}" "${mybox_delete_name%.}"

    """
    let script = decode + browserDirectoryCheck + """

    if [ ! -e "./$2" ] && [ ! -L "./$2" ]; then
        printf '%s\\n' 'This item no longer exists. Refresh the folder.' >&2
        exit 1
    fi
    exec /bin/rm -r --one-file-system --preserve-root=all -- "./$2"
    """
    _ = try backend.run(["exec", id, "/bin/sh", "-c", script, "mybox-files-delete", encoded(parent), encoded(name)], capture: true, inheritInput: false)
}

private func browserCreateFolder(_ value: String, id: String, backend: Backend) throws {
    let path = try WorkspacePaths.absolute(value)
    guard path != "/workspace" else { throw WorkspaceFileError("Choose a new folder inside /workspace.") }
    let parent = (path as NSString).deletingLastPathComponent
    let name = try WorkspacePaths.name((path as NSString).lastPathComponent)
    func encoded(_ argument: String) -> String {
        argument.utf8.map { String(format: "\\0%03o", Int($0)) }.joined()
    }
    let decode = #"""
    mybox_folder_parent=$(printf '%b.' "$1")
    mybox_folder_name=$(printf '%b.' "$2")
    set -- "${mybox_folder_parent%.}" "${mybox_folder_name%.}"

    """#
    let script = decode + browserDirectoryCheck + #"""

    if [ -e "./$2" ] || [ -L "./$2" ]; then
        echo 'An item already exists at this path. Choose another folder name.' >&2
        exit 1
    fi
    # No -p: an existing destination, including one created after the check,
    # must fail. The physical parent check rejects paths through symlinks.
    exec /bin/mkdir -- "./$2"
    """#
    _ = try backend.run(["exec", id, "/bin/sh", "-c", script, "mybox-files-create-folder", encoded(parent), encoded(name)], capture: true, inheritInput: false)
}

func browseWorkspace(_ box: String, backend: Backend) throws {
    _ = try containerID(box)
    try approveBoxAccess("files", box: box, arguments: [])
    let id = try backend.ready(box)
    backend.includesCommandDiagnostics = true
    let stream = WorkspaceFileStream(input: STDIN_FILENO, output: STDOUT_FILENO)
    try stream.send(.init(kind: "ready", version: 1))
    while let request = try stream.receive() {
        // An incomplete byte stream cannot be resumed safely. Only errors before
        // a transfer starts (or after it finishes) leave the session reusable.
        var transferring = false
        do {
            guard let value = request.path else { throw WorkspaceFileError("Missing workspace path.") }
            let path = try WorkspacePaths.absolute(value)
            switch request.kind {
            case "move":
                guard let destination = request.destination else { throw WorkspaceFileError("Missing destination folder.") }
                try browserMove(path, into: destination, id: id, backend: backend)
                try stream.send(.init(kind: "done", path: path))
            case "createFolder":
                try browserCreateFolder(path, id: id, backend: backend)
                try stream.send(.init(kind: "done", path: path))
            case "readText":
                let snapshot = try readWorkspaceText(path, id: id, backend: backend)
                try stream.send(.init(kind: "text", path: path, text: snapshot.text, revision: snapshot.revision, writable: snapshot.writable))
            case "saveText":
                guard let text = request.text, let revision = request.revision else { throw WorkspaceFileError("Missing text or file version.") }
                let saved = try saveWorkspaceText(path, text: text, revision: revision, id: id, backend: backend)
                try stream.send(.init(kind: saved.saved ? "savedText" : "textConflict", path: path, text: saved.snapshot.text,
                    revision: saved.snapshot.revision, writable: saved.snapshot.writable, recoveryPath: saved.recoveryPath))
            case "list":
                let listing = try browserList(path, id: id, backend: backend)
                try stream.send(.init(kind: "listing", path: path, entries: listing.entries, skipped: listing.skippedNames))
            case "delete":
                try browserDelete(path, id: id, backend: backend)
                try stream.send(.init(kind: "done"))
            case "upload":
                guard let names = request.names, names.count == 1 else { throw WorkspaceFileError("Choose one upload at a time.") }
                let name = try WorkspacePaths.name(names[0])
                let existing = try browserList(path, id: id, backend: backend).entries
                guard !existing.contains(where: { ($0.path as NSString).lastPathComponent == name }) else {
                    throw WorkspaceFileError("\(name.debugDescription) already exists in \(path). Nothing was replaced.")
                }
                let temporary = try TemporaryFolder()
                defer { withExtendedLifetime(temporary) {} }
                try stream.send(.init(kind: "accept"))
                transferring = true
                let (payload, skipped) = try WorkspaceFileTransfer.receive(from: stream, into: temporary.url)
                transferring = false
                try browserUpload(payload, name: name, directory: path, id: id, backend: backend)
                try stream.send(.init(kind: "done", skipped: skipped))
            case "download":
                let temporary = try TemporaryFolder()
                defer { withExtendedLifetime(temporary) {} }
                let payload = temporary.url.appendingPathComponent("payload")
                try exportFiles(box, path: path, destination: payload, backend: backend, readyID: id)
                try stream.send(.init(kind: "accept"))
                transferring = true
                _ = try WorkspaceFileTransfer.send(payload, to: stream, skipLinks: false)
                transferring = false
            default: throw WorkspaceFileError("Unsupported file-browser operation.")
            }
        } catch {
            if transferring { throw error }
            let description = error is CommandFailed ? "The box could not complete this file operation. The folder may have changed or may not be accessible." : String(describing: error)
            try stream.send(.init(kind: "error", message: description))
        }
    }
}
