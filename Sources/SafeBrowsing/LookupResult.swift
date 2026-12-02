import Foundation

// MARK: ServiceLookupResult

/**
 Verdict of one Safe Browsing provider for a URL.

 The flags are the ones of `SSBServiceLookupResult` in the framework.
 `isGlobalCache` is new in macOS 15: it is nil before, and then left out of the text and of the JSON.
 */
public struct ServiceLookupResult: Sendable, Equatable, Codable {
    /**
     Provider identifier, e.g. `SSBProviderGoogle` or `SSBProviderApple`.
     */
    public let provider: String

    public let isPhishing: Bool
    public let isMalware: Bool
    public let isUnwantedSoftware: Bool

    /**
     Whether the provider flagged the URL, for any reason.
     */
    public let isKnownToBeUnsafe: Bool

    /**
     Whether the URL is in the global cache of the provider, its list of URLs likely to be safe.
     Nil when the framework does not have this flag, before macOS 15.
     */
    public let isGlobalCache: Bool?

    /**
     A verdict made of a provider and its flags. A flag that is not given is false, and `isGlobalCache` is nil.
     */
    public init(
        provider: String,
        isPhishing: Bool = false,
        isMalware: Bool = false,
        isUnwantedSoftware: Bool = false,
        isKnownToBeUnsafe: Bool = false,
        isGlobalCache: Bool? = nil,
    ) {
        self.provider = provider
        self.isPhishing = isPhishing
        self.isMalware = isMalware
        self.isUnwantedSoftware = isUnwantedSoftware
        self.isKnownToBeUnsafe = isKnownToBeUnsafe
        self.isGlobalCache = isGlobalCache
    }
}

extension ServiceLookupResult: CustomStringConvertible {
    /**
     The provider and the flags it has, e.g. `SSBProviderApple{phishing=true malware=false unwanted=false unsafe=true cache=false}`.
     */
    public var description: String {
        self.description(colored: false)
    }

    /**
     The description, with the colors of a terminal when colored is true:
     in red when the provider flagged the URL, its false flags aside.
     */
    public func description(colored: Bool) -> String {
        let unsafe = colored && self.isKnownToBeUnsafe
        let flags = [
            ("phishing", self.isPhishing),
            ("malware", self.isMalware),
            ("unwanted", self.isUnwantedSoftware),
            ("unsafe", self.isKnownToBeUnsafe),
            ("cache", self.isGlobalCache),
        ].compactMap { name, flag in
            // A flag the framework does not have is left out.
            // A false flag of a provider in red stays in the color of the terminal.
            flag.map { unsafe && !$0 ? "\(plain)\(name)=false\(red)" : "\(name)=\($0)" }
        }
        let text = "\(self.provider){\(flags.joined(separator: " "))}"

        return unsafe ? "\(red)\(text)\(reset)" : text
    }
}

// MARK: - LookupResult

/**
 Verdicts of the Safe Browsing providers for a URL.

 The service fails open: when it can't confirm a match with the provider, e.g. offline
 or backing off after too many lookups, the provider reads as not flagged and no error is raised.
 */
public struct LookupResult: Sendable, Equatable, Codable {
    /**
     The URL looked up.
     */
    public let url: URL

    /**
     One verdict per provider, in the order the service returned them.
     */
    public let services: [ServiceLookupResult]

    /**
     Time the service took to answer, in milliseconds.

     About a millisecond when it answers from its database or its cache,
     tens of milliseconds or more when it asks a provider.
     */
    public let milliseconds: Int

    /**
     The expression of the URL that matched, e.g. `example.com/`:
     the host name or one of its suffixes, with the path or one of its prefixes.

     The service does not say which one: it is read in its databases, with `matchedExpressions(in:)`.
     Nil when the URL is not flagged, or when the databases were not read, and then left out of the JSON.
     */
    public let expression: String?

    public init(url: URL, services: [ServiceLookupResult], milliseconds: Int = 0, expression: String? = nil) {
        self.url = url
        self.services = services
        self.milliseconds = milliseconds
        self.expression = expression
    }

    /**
     Whether a provider flagged the URL, for any reason.
     */
    public var isKnownToBeUnsafe: Bool {
        self.services.contains { $0.isKnownToBeUnsafe }
    }

    // MARK: - Output

    /**
     JSON-encoded string, keys sorted.

     When pretty parameter is false: text is compact, single line.
     When pretty parameter is true: text is indented, human-readable.
     */
    public func json(pretty: Bool = false) throws -> String {
        try encoded(self, pretty: pretty)
    }
}

/**
 JSON-encoded string of a value, keys sorted, indented when pretty is true.
 */
func encoded(_ value: some Encodable, pretty: Bool) throws -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]

    if pretty {
        encoder.outputFormatting.insert(.prettyPrinted)
    }

    return try String(decoding: encoder.encode(value), as: UTF8.self)
}

extension LookupResult: CustomStringConvertible {
    /**
     The URL, the verdict of each provider and the time the service took,
     e.g. `http://example.com/ -> 2 services: SSBProviderGoogle{…} SSBProviderApple{…} [110ms]`.
     */
    public var description: String {
        self.description(colored: false)
    }

    /**
     The description, with the colors of a terminal when colored is true:
     the URL and each provider that flagged it in red, its false flags aside.
     */
    public func description(colored: Bool) -> String {
        let url = self.highlight(self.url.absoluteString, colored: colored)
        let services = self.services.map { $0.description(colored: colored) }.joined(separator: " ")

        return "\(url) -> \(self.services.count) services: \(services) [\(self.milliseconds)ms]"
    }

    /**
     The text in red when a provider flagged the URL and colored is true, as is otherwise.
     */
    public func highlight(_ text: String, colored: Bool) -> String {
        colored && self.isKnownToBeUnsafe ? "\(red)\(text)\(reset)" : text
    }
}

// MARK: - Matched expressions

public extension LookupResult {
    /**
     The expressions of the URL that a database of threats has a hash prefix of, when the URL is flagged.

     The service does not say which expression matched. The databases of the providers that flagged the URL do:
     `SSBProviderApple` flags what a database of `apple` lists.

     ```swift
     let result = try await lookUp("https://www.example.com/a")
     let matched = try result.matchedExpressions(in: BrowsingDatabases())    // ["example.com/"]
     ```

     - Returns: Empty when the URL is not flagged. More than one when the databases can't tell them apart:
       each of them has a hash prefix there, and the provider is the one that knows the full hash.
     */
    func matchedExpressions(in databases: BrowsingDatabases) -> [String] {
        guard self.isKnownToBeUnsafe else {
            return []
        }
        let providers = self.services.filter(\.isKnownToBeUnsafe).map { $0.provider.replacingOccurrences(of: "SSBProvider", with: "").lowercased() }
        let search = DatabaseLookupResult(url: self.url, expressions: [], fullHashRequests: databases.performURLLookup(self.url))

        return search.matchedExpressions(providers: Set(providers))
    }

    /**
     The result with this expression as the one that matched.
     */
    func with(expression: String?) -> LookupResult {
        LookupResult(url: self.url, services: self.services, milliseconds: self.milliseconds, expression: expression)
    }
}

// MARK: - Colors

let red = "\u{1B}[31m"
private let plain = "\u{1B}[39m"
let reset = "\u{1B}[0m"
