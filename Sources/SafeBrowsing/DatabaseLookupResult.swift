import Foundation
import os

private let logger = Logger(subsystem: "asbs", category: "database")

/**
 The hash prefixes of a URL found in the databases of the service, without asking the service.

 A match is not a verdict. A database of threats keeps only the first bytes of each hash,
 so another URL can have the same hash prefix. The service has to check the full hash with the provider.
 */
public struct DatabaseLookupResult: Sendable, Equatable, Encodable {
    /**
     The URL searched for.
     */
    public let url: URL

    /**
     The expressions of the URL: the strings whose hashes were searched for.

     The whole one comes first, e.g. `www.example.com/a?b`, then `www.example.com/a`, `example.com/`.
     */
    public let expressions: [String]

    /**
     One request for each database that has a hash prefix of the URL: what the service would check with a provider.
     */
    public let fullHashRequests: [FullHashRequest]

    /**
     A result made of its three parts.
     */
    public init(url: URL, expressions: [String], fullHashRequests: [FullHashRequest]) {
        self.url = url
        self.expressions = expressions
        self.fullHashRequests = fullHashRequests
    }

    /**
     Whether a database of threats has a hash prefix of the URL: the service would check its full hash with the provider.
     */
    public var needsFullHashCheck: Bool {
        self.fullHashRequests.contains { !$0.isGlobalCache }
    }

    /**
     The expressions a database of threats has a hash prefix of, in the order they were found, e.g. `["example.com/"]`.

     - Parameter providers: The providers to keep the databases of, e.g. `["apple"]`.
       Each provider when nil, and when none of these has a database of threats with a hash prefix of the URL.
     */
    public func matchedExpressions(providers: Set<String>? = nil) -> [String] {
        let requests = self.fullHashRequests.filter { !$0.isGlobalCache }
        let kept = providers.map { providers in requests.filter { providers.contains($0.provider) } } ?? []
        var expressions = [String]()

        for request in kept.isEmpty ? requests : kept where !expressions.contains(request.expression) {
            expressions.append(request.expression)
        }

        return expressions
    }

    // MARK: - Output

    private enum CodingKeys: String, CodingKey {
        case url, fullHashRequests
    }

    /**
     Encode the URL and the requests.
     The expressions that were searched for are left out: they are many, and each one that matched is in its request.
     */
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)

        try container.encode(self.url, forKey: .url)
        try container.encode(self.fullHashRequests, forKey: .fullHashRequests)
    }

    /**
     JSON-encoded string, keys sorted.

     When pretty parameter is false: text is compact, single line.
     When pretty parameter is true: text is indented, human-readable.
     */
    public func json(pretty: Bool = false) throws -> String {
        try encoded(self, pretty: pretty)
    }
}

extension DatabaseLookupResult: CustomStringConvertible {
    /**
     One line of text: the expression that matched, then each database that has its hash prefix.
     When nothing matched, the line has the whole expression of the URL.

     ```
     example.com/ -> apple,social_engineering,any_platform,url_expression{hashPrefix=73d986e0}
     www.example.com/a -> no match
     ```
     */
    public var description: String {
        self.description(colored: false)
    }

    /**
     The description, with the colors of a terminal when colored is true:
     an expression is in red when a database of threats has its hash prefix.
     */
    public func description(colored: Bool) -> String {
        guard !self.fullHashRequests.isEmpty else {
            return "\(self.expressions.first ?? self.url.absoluteString) -> no match"
        }
        // One part for each expression that matched, in the order they were found.
        var expressions = [String]()

        for request in self.fullHashRequests where !expressions.contains(request.expression) {
            expressions.append(request.expression)
        }

        return expressions.map { expression in
            let requests = self.fullHashRequests.filter { $0.expression == expression }
            let databases = requests.map { "\($0.databaseName){hashPrefix=\($0.hashPrefix.hexadecimal)}" }.joined(separator: " ")
            let isThreat = requests.contains { !$0.isGlobalCache }

            return "\(colored && isThreat ? "\(red)\(expression)\(reset)" : expression) -> \(databases)"
        }.joined(separator: ", ")
    }

    /**
     The text in red when a database of threats has a hash prefix of the URL and colored is true. The text as it is otherwise.
     */
    public func highlight(_ text: String, colored: Bool) -> String {
        colored && self.needsFullHashCheck ? "\(red)\(text)\(reset)" : text
    }
}

extension FullHashRequest: Encodable {
    private enum CodingKeys: String, CodingKey {
        case provider, threatType, platformType, threatEntryType, hashPrefix, expression
    }

    /**
     Encode with the names of the framework as keys, and the hash prefix in hexadecimal.
     */
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)

        try container.encode(self.provider, forKey: .provider)
        try container.encode(self.threatListDescriptor.threatType, forKey: .threatType)
        try container.encode(self.threatListDescriptor.platformType, forKey: .platformType)
        try container.encode(self.threatListDescriptor.threatEntryType, forKey: .threatEntryType)
        try container.encode(self.hashPrefix.hexadecimal, forKey: .hashPrefix)
        try container.encode(self.expression, forKey: .expression)
    }
}

public extension BrowsingDatabases {
    /**
     Search the databases for a domain name or a URL, without asking the service.
     The string is normalized first, as it is for a lookup.

     ```swift
     let result = try databases.performURLLookup("example.com/path")
     print(result.url)                   // http://example.com/path
     print(result.needsFullHashCheck)    // true when a database of threats has a hash prefix of it
     ```

     - Throws: `LookupError.invalidURL` when the string is neither a domain name nor a URL.
     */
    func performURLLookup(_ string: String) throws -> DatabaseLookupResult {
        let url = try normalizedURL(string)
        let result = DatabaseLookupResult(url: url, expressions: CanonicalURL(url)?.expressions ?? [], fullHashRequests: self.performURLLookup(url))

        logger.debug("Search \(result.description, privacy: .public)")

        return result
    }
}

extension Data {
    /**
     The bytes in hexadecimal, e.g. `73d986e0`.
     */
    var hexadecimal: String {
        self.map { String(format: "%02x", $0) }.joined()
    }
}
