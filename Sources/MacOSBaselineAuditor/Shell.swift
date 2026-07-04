import Foundation

actor Shell {
    private var adminAuditEnabled = false
    private var adminEvidence: [String: ShellOutput] = [:]

    func setAdminAuditEnabled(_ enabled: Bool) {
        adminAuditEnabled = enabled
        if !enabled {
            adminEvidence = [:]
        }
    }

    func collectAdminAuditEvidence(_ commands: [AdminAuditCommand]) async -> ShellOutput {
        adminAuditEnabled = false
        adminEvidence = [:]

        let output = await runElevated(
            adminEvidenceScript(for: commands),
            timeout: 120,
            displayCommand: "Collect administrator audit evidence"
        )

        if output.status == 0 {
            adminEvidence = parseAdminEvidence(output.stdout, commands: commands)
            adminAuditEnabled = !adminEvidence.isEmpty
        }

        return output
    }

    func hasAdminAuditEvidence() -> Bool {
        adminAuditEnabled && !adminEvidence.isEmpty
    }

    func run(_ launchPath: String, _ arguments: [String] = [], timeout: TimeInterval = 8) async -> ShellOutput {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments

        let command = displayCommand(launchPath, arguments)
        let tempRoot = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let outputID = UUID().uuidString
        let stdoutURL = tempRoot.appendingPathComponent("MacOSBaselineAuditor-\(outputID).stdout")
        let stderrURL = tempRoot.appendingPathComponent("MacOSBaselineAuditor-\(outputID).stderr")

        FileManager.default.createFile(atPath: stdoutURL.path, contents: nil)
        FileManager.default.createFile(atPath: stderrURL.path, contents: nil)

        guard let stdoutHandle = try? FileHandle(forWritingTo: stdoutURL),
              let stderrHandle = try? FileHandle(forWritingTo: stderrURL)
        else {
            return ShellOutput(command: command, status: 126, stdout: "", stderr: "Unable to create temporary output files.")
        }

        defer {
            try? stdoutHandle.close()
            try? stderrHandle.close()
            try? FileManager.default.removeItem(at: stdoutURL)
            try? FileManager.default.removeItem(at: stderrURL)
        }

        process.standardOutput = stdoutHandle
        process.standardError = stderrHandle

        do {
            try process.run()
        } catch {
            return ShellOutput(command: command, status: 127, stdout: "", stderr: error.localizedDescription)
        }

        let task = Task {
            try await Task.sleep(for: .seconds(timeout))
            if process.isRunning {
                process.terminate()
            }
        }

        process.waitUntilExit()
        task.cancel()

        try? stdoutHandle.close()
        try? stderrHandle.close()

        let outData = (try? Data(contentsOf: stdoutURL)) ?? Data()
        let errData = (try? Data(contentsOf: stderrURL)) ?? Data()

        return ShellOutput(
            command: command,
            status: process.terminationStatus,
            stdout: String(data: outData, encoding: .utf8) ?? "",
            stderr: String(data: errData, encoding: .utf8) ?? ""
        )
    }

    func runShell(_ command: String, timeout: TimeInterval = 20) async -> ShellOutput {
        await run("/bin/zsh", ["-lc", command], timeout: timeout)
    }

    func runElevated(_ command: String, timeout: TimeInterval = 60, displayCommand: String? = nil) async -> ShellOutput {
        let seconds = max(1, Int(timeout.rounded(.up)))
        let script = """
        with timeout of \(seconds) seconds
            do shell script "\(appleScriptEscaped(command))" with administrator privileges
        end timeout
        """
        let output = await run("/usr/bin/osascript", ["-e", script], timeout: timeout + 3)
        return ShellOutput(
            command: displayCommand ?? command,
            status: output.status,
            stdout: output.stdout,
            stderr: output.stderr
        )
    }

    func runAudited(_ launchPath: String, _ arguments: [String] = [], timeout: TimeInterval = 8, preferAdmin: Bool = false) async -> ShellOutput {
        guard preferAdmin && adminAuditEnabled else {
            return await run(launchPath, arguments, timeout: timeout)
        }

        let display = displayCommand(launchPath, arguments)
        if let cached = adminEvidence[display] {
            return cached
        }

        return await run(launchPath, arguments, timeout: timeout)
    }

    private func appleScriptEscaped(_ command: String) -> String {
        command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }

    private func displayCommand(_ launchPath: String, _ arguments: [String]) -> String {
        ([launchPath] + arguments).map(shellQuoted).joined(separator: " ")
    }

    private func adminEvidenceScript(for commands: [AdminAuditCommand]) -> String {
        var segments = ["set +e"]
        for (index, command) in commands.enumerated() {
            let display = displayCommand(command.launchPath, command.arguments)
            segments.append("printf '\\n__MHA_BEGIN_\(index)__\\n'")
            segments.append("\(display) 2>&1")
            segments.append("status=$?")
            segments.append("printf '\\n__MHA_STATUS_\(index)_%s__\\n' \"$status\"")
            segments.append("printf '__MHA_END_\(index)__\\n'")
        }
        segments.append("exit 0")
        return segments.joined(separator: "; ")
    }

    private func parseAdminEvidence(_ output: String, commands: [AdminAuditCommand]) -> [String: ShellOutput] {
        var parsed: [String: ShellOutput] = [:]

        for (index, command) in commands.enumerated() {
            let begin = "__MHA_BEGIN_\(index)__"
            let end = "__MHA_END_\(index)__"
            guard let beginRange = output.range(of: begin),
                  let endRange = output.range(of: end, range: beginRange.upperBound..<output.endIndex)
            else {
                continue
            }

            let body = String(output[beginRange.upperBound..<endRange.lowerBound])
            let statusPattern = "__MHA_STATUS_\(index)_(-?[0-9]+)__"
            var status: Int32 = 0
            var commandOutput = body

            if let statusRange = body.range(of: statusPattern, options: .regularExpression) {
                let marker = String(body[statusRange])
                let statusPrefix = "__MHA_STATUS_\(index)_"
                let statusText = marker
                    .dropFirst(statusPrefix.count)
                    .dropLast(2)
                if let value = Int32(String(statusText)) {
                    status = value
                }
                commandOutput = String(body[..<statusRange.lowerBound])
            }

            let display = displayCommand(command.launchPath, command.arguments)
            parsed[display] = ShellOutput(
                command: display,
                status: status,
                stdout: commandOutput.trimmingCharacters(in: .whitespacesAndNewlines),
                stderr: ""
            )
        }

        return parsed
    }

    private func shellQuoted(_ value: String) -> String {
        guard !value.isEmpty else { return "''" }
        if value.range(of: #"^[A-Za-z0-9_/\-.:=,@%+]+$"#, options: .regularExpression) != nil {
            return value
        }
        return "'\(value.replacingOccurrences(of: "'", with: "'\\''"))'"
    }
}

extension String {
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }

    func containsInsensitive(_ needle: String) -> Bool {
        range(of: needle, options: [.caseInsensitive, .diacriticInsensitive]) != nil
    }
}
