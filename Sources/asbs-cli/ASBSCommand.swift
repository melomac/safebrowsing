/**
 Safe Browsing CLI
 using the Safe Browsing service of the system
 */

import ArgumentParser
import Foundation
import os
import SafeBrowsing

private let logger = Logger(subsystem: "asbs", category: "command")

@main
struct ASBSCommand: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "asbs",
        abstract: "Look up domains or URLs with the Safe Browsing service of the system.",
        version: "1.0.0",
    )

    @Argument(help: "Domain name(s) or URL(s) to look up.")
    var names: [String]

    @Flag(name: .shortAndLong, help: "Output JSON instead of text.")
    var json = false

    @Flag(name: .shortAndLong, help: "Make the JSON output more human-readable.")
    var readable = false

    @Flag(name: .shortAndLong, help: "Print each name as given only, in red when flagged.")
    var quiet = false

    func run() async throws {
        // Colors in a terminal only, a pipe gets the text as is,
        // and not in a dumb terminal or when NO_COLOR is set: https://no-color.org
        let environment = ProcessInfo.processInfo.environment
        let colored = isatty(STDOUT_FILENO) != 0 && environment["TERM"] != "dumb" && environment["NO_COLOR", default: ""].isEmpty

        logger.debug("asbs \(Self.configuration.version, privacy: .public): look up \(self.names.count) names")

        for name in self.names {
            do {
                let result = try await lookUp(name)

                if self.json {
                    try print(result.json(pretty: self.readable))
                } else if self.quiet {
                    print(result.highlight(name, colored: colored))
                } else {
                    print(result.description(colored: colored))
                }
                // In a pipe, pass the result on now rather than when the buffer is full.
                fflush(nil)
            } catch {
                try? FileHandle.standardError.write(contentsOf: Data("Error: \(name): \(error.localizedDescription)\n".utf8))
            }
        }
    }

    func validate() throws {
        guard !self.json || !self.quiet else {
            throw ValidationError("Cannot specify both --json and --quiet")
        }
    }
}
