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

    @Test func `databases of the system have the test pages`() throws {
        let databases = try BrowsingDatabases()
        let malware = try #require(URL(string: "http://testsafebrowsing.appspot.com/s/malware.html"))
        let phishing = try #require(URL(string: "http://testsafebrowsing.appspot.com/s/phishing.html"))

        #expect(databases.performURLLookup(malware).map(\.databaseName).contains("google,malware,osx,url_expression"))
        #expect(databases.performURLLookup(phishing).map(\.databaseName).contains("google,social_engineering,osx,url_expression"))
    }

    @Test func `databases read from the files are the ones the framework reports`() async throws {
        let databases = try BrowsingDatabases()
        let reported = try await databaseStatus()

        #expect(Set(databases.databases.map(\.name)) == Set(reported.map(\.name)))
        // A database the service updated between the two readings is left aside.
        for database in databases.databases {
            let status = try #require(reported.first { $0.name == database.name })

            if status.lastUpdateTime == database.lastUpdateTime {
                #expect(status.hashCount == database.hashCount)
            }
        }
    }
}

// MARK: - Database status of the framework

@objc private protocol SSBDatabaseStatusContext {
    @objc(_getDatabaseStatusWithCompletionHandler:)
    func getDatabaseStatus(_ completionHandler: @escaping @Sendable (AnyObject?, NSError?) -> Void)
}

@objc private protocol SSBDatabaseStatus {
    var databaseCount: UInt { get }

    @objc(nameOfDatabaseAtIndex:)
    func nameOfDatabase(at index: UInt) -> String
    @objc(hashCountOfDatabaseAtIndex:)
    func hashCountOfDatabase(at index: UInt) -> UInt32
    @objc(lastUpdateTimeOfDatabaseAtIndex:)
    func lastUpdateTimeOfDatabase(at index: UInt) -> Date
}

private struct ReportedDatabase {
    let name: String
    let hashCount: Int
    let lastUpdateTime: Date
}

/**
 What `_SSBDatabaseStatus` says of each database of the service.
 */
private func databaseStatus() async throws -> [ReportedDatabase] {
    let selector = NSSelectorFromString("_getDatabaseStatusWithCompletionHandler:")

    try #require(Library.isSafariSafeBrowsingLoaded)

    let lookupContext = try #require(NSClassFromString("SSBLookupContext") as? NSObject.Type)
    let shared = try #require(lookupContext.perform(NSSelectorFromString("sharedLookupContext"))?.takeUnretainedValue())

    // Asked outside the macro: Swift 6.3 and 6.4.0 crash on a method of `AnyObject` that is called inside it.
    let hasStatus = shared.responds(to: selector)

    try #require(hasStatus)

    return try await withCheckedThrowingContinuation { continuation in
        unsafeBitCast(shared, to: (any SSBDatabaseStatusContext).self).getDatabaseStatus { status, error in
            guard let status else {
                continuation.resume(throwing: error ?? LookupError.noResult)
                return
            }
            let databases = unsafeBitCast(status, to: (any SSBDatabaseStatus).self)

            continuation.resume(returning: (0 ..< databases.databaseCount).map {
                ReportedDatabase(
                    name: databases.nameOfDatabase(at: $0),
                    hashCount: Int(databases.hashCountOfDatabase(at: $0)),
                    lastUpdateTime: databases.lastUpdateTimeOfDatabase(at: $0),
                )
            })
        }
    }
}
