/**
 Tests for SafeBrowsing.

 The lookup tests query the Safe Browsing service of the system with the test pages of Google Safe Browsing.

 Run with: swift test
 */

import Foundation
@testable import SafeBrowsing
import Testing

// MARK: Normalize

struct NormalizeTests {
    @Test func `domain name gets a scheme and a path`() {
        #expect(normalize("example.com") == "http://example.com/")
        #expect(normalize("example.com:8080/a") == "http://example.com:8080/a")
        #expect(normalize("ftp.example.com") == "ftp://ftp.example.com/")
    }

    @Test func `URL keeps its parts`() {
        #expect(normalize("https://example.com/a?q=1#fragment") == "https://example.com/a?q=1#fragment")
        #expect(normalize("x://example.com/a") == "x://example.com/a")
    }

    @Test func `dot segments are removed`() {
        #expect(normalize("example.com/a/./b/../c") == "http://example.com/a/c")
    }

    @Test func `IPv4 address is rewritten`() {
        #expect(normalize("http://127.1/") == "http://127.0.0.1/")
        #expect(normalize("http://0x7f.0.0.1/") == "http://127.0.0.1/")
    }

    @Test func `IPv6 address gets its brackets`() {
        #expect(normalize("2001:db8::1") == "http://[2001:db8::1]/")
        #expect(normalize("[2001:db8::1]:8080/a") == "http://[2001:db8::1]:8080/a")
    }

    @Test func `neither a domain name nor a URL`() {
        #expect(normalize("") == nil)
        #expect(normalize("not a URL") == nil)
        #expect(normalize("/a/path") == nil)
    }
}

// MARK: - Output

struct OutputTests {
    let result: LookupResult

    init() throws {
        self.result = try LookupResult(
            url: #require(URL(string: "http://example.com/a")),
            services: [
                ServiceLookupResult(provider: "SSBProviderGoogle"),
                ServiceLookupResult(provider: "SSBProviderApple", isPhishing: true, isKnownToBeUnsafe: true),
            ],
            milliseconds: 110,
        )
    }

    @Test func `description is one line of text`() {
        let google = "SSBProviderGoogle{phishing=false malware=false unwanted=false unsafe=false cache=false}"
        let apple = "SSBProviderApple{phishing=true malware=false unwanted=false unsafe=true cache=false}"

        #expect(self.result.description == "http://example.com/a -> 2 services: \(google) \(apple) [110ms]")
    }

    @Test func `colored description has the URL and the provider that flagged it in red, its false flags aside`() {
        let red = "\u{1B}[31m", plain = "\u{1B}[39m", reset = "\u{1B}[0m"
        let google = "SSBProviderGoogle{phishing=false malware=false unwanted=false unsafe=false cache=false}"
        let falses = ["malware", "unwanted", "cache"].map { "\(plain)\($0)=false\(red)" }
        let apple = "\(red)SSBProviderApple{phishing=true \(falses[0]) \(falses[1]) unsafe=true \(falses[2])}\(reset)"

        #expect(self.result.description(colored: true) == "\(red)http://example.com/a\(reset) -> 2 services: \(google) \(apple) [110ms]")
        #expect(self.result.description(colored: false) == self.result.description)
    }

    @Test func `colored description of a URL no provider flagged is not red`() {
        let clean = LookupResult(url: self.result.url, services: [ServiceLookupResult(provider: "SSBProviderGoogle", isGlobalCache: true)])
        let google = "SSBProviderGoogle{phishing=false malware=false unwanted=false unsafe=false cache=true}"

        #expect(clean.description(colored: true) == "http://example.com/a -> 1 services: \(google) [0ms]")
    }

    @Test func `highlight is red when a provider flags the URL`() {
        let clean = LookupResult(url: self.result.url, services: [ServiceLookupResult(provider: "SSBProviderGoogle")])

        #expect(self.result.highlight("example.com/a", colored: true) == "\u{1B}[31mexample.com/a\u{1B}[0m")
        #expect(self.result.highlight("example.com/a", colored: false) == "example.com/a")
        #expect(clean.highlight("example.com/a", colored: true) == "example.com/a")
    }

    @Test func `known to be unsafe when a provider flags the URL`() {
        let clean = LookupResult(url: self.result.url, services: [ServiceLookupResult(provider: "SSBProviderGoogle", isGlobalCache: true)])

        #expect(self.result.isKnownToBeUnsafe)
        #expect(!clean.isKnownToBeUnsafe)
    }

    @Test func `description of a provider has every flag`() {
        let every = ServiceLookupResult(
            provider: "Other",
            isPhishing: true,
            isMalware: true,
            isUnwantedSoftware: true,
            isKnownToBeUnsafe: true,
            isGlobalCache: true,
        )

        #expect(every.description == "Other{phishing=true malware=true unwanted=true unsafe=true cache=true}")
    }

    @Test func `compact JSON`() throws {
        let google = #"{"isGlobalCache":false,"isKnownToBeUnsafe":false,"isMalware":false,"isPhishing":false,"isUnwantedSoftware":false,"provider":"SSBProviderGoogle"}"#
        let apple = #"{"isGlobalCache":false,"isKnownToBeUnsafe":true,"isMalware":false,"isPhishing":true,"isUnwantedSoftware":false,"provider":"SSBProviderApple"}"#

        #expect(try self.result.json() == #"{"milliseconds":110,"services":[\#(google),\#(apple)],"url":"http://example.com/a"}"#)
    }

    @Test func `pretty JSON decodes to the same result`() throws {
        let text = try self.result.json(pretty: true)

        #expect(text.contains("\n"))
        #expect(try JSONDecoder().decode(LookupResult.self, from: Data(text.utf8)) == self.result)
    }
}

// MARK: - Feature flag

struct FeatureFlagTests {
    @Test func `feature the system does not define is off`() {
        #expect(!isFeatureEnabled("NoSuchFeature", domain: "XProtect"))
        #expect(!isFeatureEnabled("NoSuchFeature", domain: "NoSuchDomain"))
    }

    @Test func `answer of Apple Intelligence is kept only with its feature flag`() {
        #expect(!keeps(provider: "SSBProviderAppleIntelligence", appleIntelligence: false))
        #expect(keeps(provider: "SSBProviderAppleIntelligence", appleIntelligence: true))
        #expect(keeps(provider: "SSBProviderApple", appleIntelligence: false))
    }
}

// MARK: - Lookup

struct LookupTests {
    @Test func phishing() async throws {
        let result = try await lookUp("http://testsafebrowsing.appspot.com/s/phishing.html")

        #expect(result.services.contains { $0.isPhishing && $0.isKnownToBeUnsafe })
    }

    @Test func malware() async throws {
        let result = try await lookUp("http://testsafebrowsing.appspot.com/s/malware.html")

        #expect(result.services.contains { $0.isMalware && $0.isKnownToBeUnsafe })
    }

    @Test func `unwanted software`() async throws {
        let result = try await lookUp("http://testsafebrowsing.appspot.com/s/unwanted.html")

        #expect(result.services.contains { $0.isUnwantedSoftware && $0.isKnownToBeUnsafe })
    }

    @Test func `URL without a scheme`() async throws {
        let result = try await lookUp("testsafebrowsing.appspot.com/s/x/../phishing.html")

        #expect(result.url.absoluteString == "http://testsafebrowsing.appspot.com/s/phishing.html")
        #expect(result.services.contains { $0.isPhishing })
    }

    @Test func `domain name not flagged`() async throws {
        let result = try await lookUp("apple.com")

        #expect(result.url.absoluteString == "http://apple.com/")
        #expect(!result.services.isEmpty)
        #expect(!result.services.contains { $0.isKnownToBeUnsafe })
    }

    @Test func `neither a domain name nor a URL`() async {
        await #expect(throws: LookupError.invalidURL("not a URL")) {
            try await lookUp("not a URL")
        }
    }
}
