import Foundation
@testable import SafeBrowsing
import Testing

/**
 A provider as the framework has it before macOS 15: no `isGlobalCache`.
 */
private final class OlderServiceLookupResult: NSObject {
    @objc let provider = "SSBProviderApple"
    @objc let isPhishing = true
    @objc let isMalware = false
    @objc let isUnwantedSoftware = false
    @objc let isKnownToBeUnsafe = true
}

/**
 A provider as the framework could have it on a newer macOS: with a flag that this package does not know.
 */
private final class NewerServiceLookupResult: NSObject {
    @objc let provider = "SSBProviderGoogle"
    @objc let isPhishing = false
    @objc let isMalware = false
    @objc let isUnwantedSoftware = false
    @objc let isKnownToBeUnsafe = false
    @objc let isGlobalCache = true
    @objc let isScam = true
}

/**
 A provider without a flag that is assumed to be there: no `isMalware`.
 */
private final class ServiceLookupResultWithoutMalware: NSObject {
    @objc let provider = "SSBProviderApple"
    @objc let isPhishing = true
    @objc let isUnwantedSoftware = false
    @objc let isKnownToBeUnsafe = true
}

/**
 A provider with a flag that is no longer a Boolean: `isPhishing` is a string.
 */
private final class ServiceLookupResultWithOtherTypes: NSObject {
    @objc let provider = "SSBProviderApple"
    @objc let isPhishing = "yes"
    @objc let isMalware = false
    @objc let isUnwantedSoftware = false
    @objc let isKnownToBeUnsafe = true
}

/**
 A result of the framework with these providers.
 */
private final class FrameworkLookupResult: NSObject {
    @objc let serviceLookupResults: [NSObject]

    init(_ serviceLookupResults: [NSObject]) {
        self.serviceLookupResults = serviceLookupResults
    }
}

struct FrameworkResultTests {
    let url = URL(string: "http://example.com/")

    @Test func `provider without the global cache flag reads the others, and a flag that is not known is left aside`() throws {
        let result = try LookupResult(url: #require(self.url), milliseconds: 3, FrameworkLookupResult([OlderServiceLookupResult(), NewerServiceLookupResult()]))

        #expect(result.services == [
            ServiceLookupResult(provider: "SSBProviderApple", isPhishing: true, isKnownToBeUnsafe: true),
            ServiceLookupResult(provider: "SSBProviderGoogle", isGlobalCache: true),
        ])
        #expect(result.services.map(\.isGlobalCache) == [nil, true])
        #expect(result.isKnownToBeUnsafe)
        #expect(result.milliseconds == 3)
        #expect(result.description == "http://example.com/ -> 2 services: SSBProviderApple{phishing=true malware=false unwanted=false unsafe=true} SSBProviderGoogle{phishing=false malware=false unwanted=false unsafe=false cache=true} [3ms]")
    }

    @Test func `result that does not have what is assumed is not available`() throws {
        let url = try #require(self.url)

        // Not a result, then a provider without an assumed flag, then a provider with a flag of another type.
        #expect(throws: LookupError.unavailable) {
            try LookupResult(url: url, milliseconds: 0, NSObject())
        }
        #expect(throws: LookupError.unavailable) {
            try LookupResult(url: url, milliseconds: 0, FrameworkLookupResult([ServiceLookupResultWithoutMalware()]))
        }
        #expect(throws: LookupError.unavailable) {
            try LookupResult(url: url, milliseconds: 0, FrameworkLookupResult([OlderServiceLookupResult(), ServiceLookupResultWithOtherTypes()]))
        }
    }
}
