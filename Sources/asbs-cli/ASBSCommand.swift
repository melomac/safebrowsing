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
        version: "1.1.0",
    )

    @Argument(help: "Domain name(s) or URL(s) to look up, read from standard input when there is none.")
    var names: [String] = []

    @Flag(name: [.customShort("d"), .long], help: "Update the local databases of the service first.")
    var update = false

    @Flag(name: .shortAndLong, help: "Search the local databases of the service only.")
    var local = false

    @Flag(name: .shortAndLong, help: "Output JSON instead of text.")
    var json = false

    @Flag(name: .shortAndLong, help: "Indent the JSON output.")
    var readable = false

    @Flag(name: .shortAndLong, help: "Print the URL only, in red when flagged.")
    var quiet = false

    @Flag(name: [.customShort("u"), .customLong("unsafe")], help: "Print the unsafe names only.")
    var unsafeOnly = false

    /**
     Most times a name is looked up again while a provider does not answer.
     */
    static let retry = 3

    /**
     Look up each name, or search for it in the local databases, and print one line for each,
     or for each one that is flagged when the unsafe names only are asked for.
     A name a provider did not answer is looked up again after a wait, shown on standard error.
     An update of the databases, when it is asked for, is over before that, with its result on standard error.
     */
    func run() async throws {
        // Colors in a terminal only, a pipe gets the text as is,
        // and not in a dumb terminal or when NO_COLOR is set.
        let environment = ProcessInfo.processInfo.environment
        let colored = isatty(STDOUT_FILENO) != 0 && environment["TERM"] != "dumb" && environment["NO_COLOR", default: ""].isEmpty

        logger.debug("asbs \(Self.configuration.version, privacy: .public): look up \(self.names.isEmpty ? "names of standard input" : "\(self.names.count) names", privacy: .public)")

        // The run ends here when the databases can't be updated: the update was asked for.
        if self.update {
            try await self.report("databases: \(updateDatabases())")
        }

        // One name on each line of standard input when none is given.
        // A terminal is not read after an update: the update can be all that was asked for.
        let names = if !self.names.isEmpty {
            AnySequence(self.names)
        } else if self.update, isatty(STDIN_FILENO) != 0 {
            AnySequence([String]())
        } else {
            AnySequence { AnyIterator { readLine()?.trimmingCharacters(in: .whitespaces) } }
        }

        // The databases the service keeps on disk. A search in them is all that `--local` does.
        // For a lookup, they tell which expression of a URL matched, which the service does not say:
        // they are read at the first URL that is flagged, and left aside when they can't be read.
        var databases = try self.local ? BrowsingDatabases() : nil
        var didReadDatabases = self.local

        for name in names where !name.isEmpty {
            do {
                let result: any Output

                if self.local, let databases {
                    // A match in the databases is not a verdict: the service is the one that checks the full hash with a provider.
                    result = try databases.performURLLookup(name)
                } else {
                    // A lookup a provider did not answer reads as not flagged, and so do the ones that follow it at once:
                    // the service asks this provider nothing for a while. So the wait comes first, then the name again.
                    let lookup = try await lookUp(name, retry: Self.retry) { wait in
                        self.report("\(name): no answer from a provider, wait \(wait.components.seconds)s")
                    }

                    if lookup.isStalled {
                        self.report("\(name): no answer from a provider after \(Self.retry) retries, give up: result is unknown")
                    }
                    if lookup.isKnownToBeUnsafe, !didReadDatabases {
                        databases = try? BrowsingDatabases()
                        didReadDatabases = true
                    }
                    result = lookup.with(expression: databases.flatMap { lookup.matchedExpressions(in: $0).first })
                }

                guard !self.unsafeOnly || result.isFlagged else {
                    continue
                }

                if self.json {
                    try print(result.json(pretty: self.readable))
                } else if self.quiet {
                    for text in result.quietTexts {
                        print(result.highlight(text, colored: colored))
                    }
                } else {
                    print(result.description(colored: colored))
                }
                // In a pipe, pass the result on now rather than when the buffer is full.
                fflush(nil)
            } catch {
                self.report("Error: \(name): \(error.localizedDescription)")
            }
        }
    }

    /**
     Write a line to standard error.
     */
    func report(_ message: String) {
        try? FileHandle.standardError.write(contentsOf: Data("\(message)\n".utf8))
    }

    /**
     Refuse a run with no name to read, and the options that do not go together.
     */
    func validate() throws {
        guard !self.names.isEmpty || self.update || isatty(STDIN_FILENO) == 0 else {
            throw ValidationError("Missing expected argument '<names> ...'")
        }
        guard !self.json || !self.quiet else {
            throw ValidationError("Cannot specify both --json and --quiet")
        }
        guard self.json || !self.readable else {
            throw ValidationError("Cannot specify --readable without --json")
        }
    }
}

/**
 What is printed for a name: the result of a lookup, or of a search in the databases.
 */
private protocol Output {
    /**
     Whether the name is flagged: the one that is printed in red, and the only one printed when the unsafe names are asked for.
     */
    var isFlagged: Bool { get }

    /**
     What is printed for the name when the output is quiet, one line for each: the left side of its line of text.
     */
    var quietTexts: [String] { get }

    func json(pretty: Bool) throws -> String
    func highlight(_ text: String, colored: Bool) -> String
    func description(colored: Bool) -> String
}

extension LookupResult: Output {
    /**
     A provider flagged the URL.
     */
    var isFlagged: Bool {
        self.isKnownToBeUnsafe
    }

    /**
     The URL that was looked up: the name, as the URL parser of curl made it.
     */
    var quietTexts: [String] {
        [self.url.absoluteString]
    }
}

extension DatabaseLookupResult: Output {
    /**
     A database of threats has a hash prefix of the URL. This is not a verdict: the service is the one that checks the full hash.
     */
    var isFlagged: Bool {
        self.needsFullHashCheck
    }

    /**
     Each expression that matched, which is a name the service can be asked about.
     The whole expression of the URL when none matched.
     */
    var quietTexts: [String] {
        let matched = self.matchedExpressions()

        return matched.isEmpty ? [self.expressions.first ?? self.url.absoluteString] : matched
    }
}
