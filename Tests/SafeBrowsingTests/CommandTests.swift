@testable import asbs_cli
import Foundation
import Testing

/**
 What a run of the tool gave.
 */
private struct Run {
    let status: Int32
    let output: String
    let error: String
}

/**
 A class of the tests: the tool is beside the bundle it is in.
 */
private final class Tests {}

/**
 Run the tool that was built with the tests, with these arguments and this text as its standard input.
 */
private func asbs(_ arguments: String..., input: String = "") throws -> Run {
    // The tool is beside the bundle of the tests, the one a class of the tests is in.
    let products = Bundle(for: Tests.self).bundleURL.deletingLastPathComponent()
    let process = Process()
    let standardInput = Pipe(), standardOutput = Pipe(), standardError = Pipe()

    process.executableURL = products.appendingPathComponent("asbs")
    process.arguments = arguments
    process.standardInput = standardInput
    process.standardOutput = standardOutput
    process.standardError = standardError
    try process.run()
    try standardInput.fileHandleForWriting.write(contentsOf: Data(input.utf8))
    try standardInput.fileHandleForWriting.close()

    let output = try standardOutput.fileHandleForReading.readToEnd() ?? Data()
    let error = try standardError.fileHandleForReading.readToEnd() ?? Data()

    process.waitUntilExit()

    return Run(status: process.terminationStatus, output: String(decoding: output, as: UTF8.self), error: String(decoding: error, as: UTF8.self))
}

struct CommandTests {
    @Test func `options that do not go together are refused`() throws {
        let both = try asbs("--json", "--quiet", "example.com")
        let alone = try asbs("--readable", "example.com")

        #expect(both.status == EX_USAGE)
        #expect(both.error.contains("Cannot specify both --json and --quiet"))
        #expect(both.output.isEmpty)
        #expect(alone.status == EX_USAGE)
        #expect(alone.error.contains("Cannot specify --readable without --json"))
        #expect(alone.output.isEmpty)
    }

    @Test func `name that is not valid is reported, an empty line is left aside, and the next line is read`() throws {
        let run = try asbs(input: "not a URL\n\n  \nalso not a URL\n")

        #expect(run.status == EXIT_SUCCESS)
        #expect(run.output.isEmpty)
        #expect(run.error.contains("Error: not a URL: Invalid domain name or URL: not a URL\n"))
        #expect(run.error.contains("Error: also not a URL: Invalid domain name or URL: also not a URL\n"))
    }
}

/**
 The tool with the databases and the service of the system: these tests run with the lookup tests.
 */
struct CommandLookupTests {
    let malware = "testsafebrowsing.appspot.com/s/malware.html"

    @Test func `local search reads names from standard input and prints one line for each`() throws {
        let run = try asbs("--local", input: "\(self.malware)\n\nasbs-check-none.invalid\n")
        let lines = run.output.split(separator: "\n")

        #expect(run.status == EXIT_SUCCESS)
        #expect(lines.count == 2)
        #expect(lines.first?.hasPrefix("\(self.malware) -> ") == true)
        #expect(lines.first?.contains("google,malware,osx,url_expression{hashPrefix=") == true)
        #expect(lines.last?.hasPrefix("asbs-check-none.invalid/ -> ") == true)
    }

    @Test func `local search prints what matched when quiet, and the requests as JSON`() throws {
        let json = try JSONSerialization.jsonObject(with: Data(asbs("--local", "--json", self.malware).output.utf8)) as? [String: Any]

        // What matched, which is not always the name as given.
        #expect(try asbs("--local", "--quiet", self.malware).output == "\(self.malware)\n")
        #expect(try asbs("--local", "--quiet", "https://www.\(self.malware)?a=1").output == "\(self.malware)\n")
        #expect(try asbs("--local", "--quiet", "asbs-check-none.invalid/a").output == "asbs-check-none.invalid/a\n")
        // In the JSON, what matched is the expression of each request.
        #expect((json?["fullHashRequests"] as? [[String: Any]])?.compactMap { $0["expression"] as? String } == [self.malware])
        #expect(json?.keys.sorted() == ["fullHashRequests", "url"])
        #expect(json?["url"] as? String == "http://\(self.malware)")
        #expect((json?["fullHashRequests"] as? [[String: Any]])?.isEmpty == false)
    }

    @Test func `local search prints the names that match a database of threats only, when the unsafe ones are asked for`() throws {
        let input = "\(self.malware)\nasbs-check-none.invalid\n"
        let run = try asbs("--local", "--unsafe", input: input)
        let lines = run.output.split(separator: "\n")

        #expect(run.status == EXIT_SUCCESS)
        #expect(lines.count == 1)
        #expect(lines.first?.hasPrefix("\(self.malware) -> ") == true)
        #expect(try asbs("--local", "--quiet", "--unsafe", input: input).output == "\(self.malware)\n")
    }

    @Test func `lookup prints the unsafe names only when they are asked for, as text and as JSON`() throws {
        let input = "\(self.malware)\nasbs-check-none.invalid\n"
        let run = try asbs("--unsafe", input: input)
        let json = try asbs("--unsafe", "--json", input: input).output.split(separator: "\n")

        #expect(run.status == EXIT_SUCCESS)
        #expect(run.output.split(separator: "\n").count == 1)
        #expect(run.output.hasPrefix("http://\(self.malware) -> "))
        // The URL when quiet, and the expression that matched in the JSON.
        #expect(try asbs("--quiet", "--unsafe", input: input).output == "http://\(self.malware)\n")
        #expect(json.first?.contains(#""expression":"\#(self.malware)""#) == true)
        #expect(json.count == 1)
        #expect(json.first?.contains(#""isKnownToBeUnsafe":true"#) == true)
    }

    @Test func `lookup prints the verdict of each provider`() throws {
        let run = try asbs(self.malware)

        #expect(run.status == EXIT_SUCCESS)
        #expect(run.output.hasPrefix("http://\(self.malware) -> "))
        #expect(run.output.contains("SSBProviderGoogle{phishing=false malware=true"))
    }

    @Test func `update is asked for first, and each provider the service updates is on standard error`() throws {
        let run = try asbs("--update", "--local", self.malware)

        #expect(run.status == EXIT_SUCCESS)
        #expect(run.error.hasPrefix("databases: "))
        #expect(run.error.contains("google updated"))
        #expect(run.output.hasPrefix("\(self.malware) -> "))
    }
}
