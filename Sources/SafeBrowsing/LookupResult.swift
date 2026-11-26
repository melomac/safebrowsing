import Foundation

// MARK: ServiceLookupResult

/**
 Verdict of one Safe Browsing provider for a URL.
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
     */
    public let isGlobalCache: Bool

    public init(
        provider: String,
        isPhishing: Bool = false,
        isMalware: Bool = false,
        isUnwantedSoftware: Bool = false,
        isKnownToBeUnsafe: Bool = false,
        isGlobalCache: Bool = false,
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
     The provider and its flags, e.g. `SSBProviderApple{phishing=true malware=false unwanted=false unsafe=true cache=false}`.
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
        ].map { name, value in
            // A false flag of a provider in red stays in the color of the terminal.
            unsafe && !value ? "\(plain)\(name)=false\(red)" : "\(name)=\(value)"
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

    public init(url: URL, services: [ServiceLookupResult], milliseconds: Int = 0) {
        self.url = url
        self.services = services
        self.milliseconds = milliseconds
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
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]

        if pretty {
            encoder.outputFormatting.insert(.prettyPrinted)
        }

        return try String(decoding: encoder.encode(self), as: UTF8.self)
    }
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

// MARK: - Colors

private let red = "\u{1B}[31m"
private let plain = "\u{1B}[39m"
private let reset = "\u{1B}[0m"
