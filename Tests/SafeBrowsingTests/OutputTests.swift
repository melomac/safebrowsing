import Foundation
@testable import SafeBrowsing
import Testing

/**
 A verdict with the five flags the framework has on this macOS: the ones given, and the others false.
 */
private func verdict(
    _ provider: String,
    isPhishing: Bool = false,
    isMalware: Bool = false,
    isUnwantedSoftware: Bool = false,
    isKnownToBeUnsafe: Bool = false,
    isGlobalCache: Bool = false,
) -> ServiceLookupResult {
    ServiceLookupResult(
        provider: provider,
        isPhishing: isPhishing,
        isMalware: isMalware,
        isUnwantedSoftware: isUnwantedSoftware,
        isKnownToBeUnsafe: isKnownToBeUnsafe,
        isGlobalCache: isGlobalCache,
    )
}

struct OutputTests {
    let result: LookupResult

    init() throws {
        self.result = try LookupResult(
            url: #require(URL(string: "http://example.com/a")),
            services: [
                verdict("SSBProviderGoogle"),
                verdict("SSBProviderApple", isPhishing: true, isKnownToBeUnsafe: true),
            ],
            milliseconds: 110,
        )
    }

    @Test func `description is one line of text`() {
        let google = "SSBProviderGoogle{phishing=false malware=false unwanted=false unsafe=false cache=false}"
        let apple = "SSBProviderApple{phishing=true malware=false unwanted=false unsafe=true cache=false}"

        #expect(self.result.description == "http://example.com/a -> 2 services: \(google) \(apple) [110ms]")
    }

    @Test func `expression that matched is in the JSON when it is known, and not in the text`() throws {
        let matched = self.result.with(expression: "example.com/")

        #expect(self.result.expression == nil)
        #expect(try !self.result.json().contains("expression"))
        #expect(try matched.json().hasPrefix(#"{"expression":"example.com/","milliseconds":110,"#))
        #expect(matched.with(expression: nil) == self.result)
        #expect(matched.description == self.result.description)
        #expect(try JSONDecoder().decode(LookupResult.self, from: Data(matched.json().utf8)) == matched)
        #expect(try JSONDecoder().decode(LookupResult.self, from: Data(self.result.json().utf8)) == self.result)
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
        let clean = LookupResult(url: self.result.url, services: [verdict("SSBProviderGoogle", isGlobalCache: true)])
        let google = "SSBProviderGoogle{phishing=false malware=false unwanted=false unsafe=false cache=true}"

        #expect(clean.description(colored: true) == "http://example.com/a -> 1 services: \(google) [0ms]")
    }

    @Test func `highlight is red when a provider flags the URL`() {
        let clean = LookupResult(url: self.result.url, services: [verdict("SSBProviderGoogle")])

        #expect(self.result.highlight("example.com/a", colored: true) == "\u{1B}[31mexample.com/a\u{1B}[0m")
        #expect(self.result.highlight("example.com/a", colored: false) == "example.com/a")
        #expect(clean.highlight("example.com/a", colored: true) == "example.com/a")
    }

    @Test func `known to be unsafe when a provider flags the URL`() {
        let clean = LookupResult(url: self.result.url, services: [verdict("SSBProviderGoogle", isGlobalCache: true)])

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

    @Test func `global cache flag the framework does not have is left out of the text and of the JSON`() throws {
        let older = ServiceLookupResult(provider: "SSBProviderApple", isPhishing: true, isKnownToBeUnsafe: true)
        let json = #"{"isKnownToBeUnsafe":true,"isMalware":false,"isPhishing":true,"isUnwantedSoftware":false,"provider":"SSBProviderApple"}"#

        #expect(older.isGlobalCache == nil)
        #expect(older.description == "SSBProviderApple{phishing=true malware=false unwanted=false unsafe=true}")
        #expect(try encoded(older, pretty: false) == json)
        #expect(try JSONDecoder().decode(ServiceLookupResult.self, from: Data(json.utf8)) == older)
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
