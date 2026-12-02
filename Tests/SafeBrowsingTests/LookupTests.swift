/**
 Tests for SafeBrowsing.

 The lookup tests query the Safe Browsing service of the system with the test pages of Google Safe Browsing.

 Run with: swift test
 */

import Foundation
@testable import SafeBrowsing
import Testing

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
