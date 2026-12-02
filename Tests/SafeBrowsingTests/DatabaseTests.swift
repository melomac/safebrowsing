import Foundation
@testable import SafeBrowsing
import Testing

struct DatabaseTests {
    let appleDatabase = "Apple/social_engineering,any_platform,url_expression"
    let socialEngineering = ThreatListDescriptor(threatType: "social_engineering", platformType: "any_platform", threatEntryType: "url_expression")

    @Test func `URL lookup gives a request for each database that has one of its hash prefixes`() throws {
        let hashes = ["example.com/", "other.example/", "third.example/a/"].map { Array(hash($0).prefix(4)) }.sorted { $0.lexicographicallyPrecedes($1) }
        let databases = try BrowsingDatabases(directory: folder([
            self.appleDatabase: databaseFile(hashSizeBuckets: [(4, hashes)]),
            "Google/high_confidence_allowlist,osx,url_expression": databaseFile(hashSizeBuckets: [(32, [hash("apple.example/")])]),
        ]))

        #expect(databases.databases.map(\.name) == ["apple,social_engineering,any_platform,url_expression", "google,high_confidence_allowlist,osx,url_expression"])
        #expect(databases.databases.map(\.provider) == ["apple", "google"])
        #expect(databases.databases.first?.threatListDescriptor == self.socialEngineering)
        #expect(databases.databases.map(\.hashCount) == [3, 1])
        #expect(databases.databases.map(\.isGlobalCache) == [false, true])
        #expect(databases.databases.first?.lastUpdateTime == Date(timeIntervalSince1970: 1_795_742_303))
        #expect(databases.databases.first?.nextPollingTime == Date(timeIntervalSince1970: 1_795_744_103))

        let flagged = try #require(URL(string: "http://www.example.com/a?b=1"))
        let allowed = try #require(URL(string: "http://apple.example/"))
        let unknown = try #require(URL(string: "http://example.org/"))

        #expect(databases.performURLLookup(flagged) == [
            FullHashRequest(provider: "apple", threatListDescriptor: self.socialEngineering, hashPrefix: Data(hash("example.com/").prefix(4)), expression: "example.com/"),
        ])
        #expect(databases.performURLLookup(allowed).map(\.databaseName) == ["google,high_confidence_allowlist,osx,url_expression"])
        #expect(databases.performURLLookup(allowed).map(\.isGlobalCache) == [true])
        #expect(databases.performURLLookup(allowed).first?.hashPrefix.count == 32)
        #expect(databases.performURLLookup(unknown).isEmpty)
    }

    @Test func `database with hash size buckets of several sizes`() throws {
        let short = Array(hash("example.com/").prefix(4))
        let long = Array(hash("other.example/").prefix(5))
        let databases = try BrowsingDatabases(directory: folder([self.appleDatabase: databaseFile(hashSizeBuckets: [(4, [short]), (5, [long])])]))

        #expect(databases.databases.first?.hashCount == 2)
        #expect(try databases.performURLLookup(#require(URL(string: "http://example.com/"))).map(\.hashPrefix) == [Data(short)])
        #expect(try databases.performURLLookup(#require(URL(string: "http://other.example/"))).map(\.hashPrefix) == [Data(long)])
    }

    @Test(arguments: [
        databaseFile(magic: "GSBX", hashSizeBuckets: []),
        databaseFile(version: 3, hashSizeBuckets: []),
        databaseFile(sizeBucketsOffset: 4000, hashSizeBuckets: []),
        databaseFile(hashSizeBuckets: [(4, [[1, 2, 3, 4]])], trailing: [0]),
        databaseFile(hashSizeBuckets: [(4, [[1, 2, 3, 4]])]).dropLast(2),
        databaseFile(hashSizeBuckets: [(33, [])]),
        databaseFile(hashSizeBuckets: [(3, [[1, 2, 3]])]),
        databaseFile(hashSizeBuckets: [(4, [[9, 9, 9, 9], [1, 2, 3, 4]])]),
        databaseFile(clientState: [1, 2, 3], hashSizeBuckets: []).prefix(37),
        Data("GSBD".utf8),
    ])
    func `file that is not as expected is refused`(file: Data) throws {
        let folder = try folder([self.appleDatabase: file])
        let error = #expect(throws: DatabaseError.self) {
            try BrowsingDatabases(directory: folder)
        }

        guard case let .failedToInitializeDatabase(path) = error else {
            Issue.record("\(String(describing: error)) is not the error of a file in an unknown format")
            return
        }
        #expect(path.hasSuffix(self.appleDatabase))
    }

    @Test func `file not named after a threat list descriptor is refused`() throws {
        let folder = try folder(["Apple/notes": databaseFile(hashSizeBuckets: [])])

        #expect(throws: DatabaseError.self) {
            try BrowsingDatabases(directory: folder)
        }
        #expect(ThreatListDescriptor("social_engineering,osx,url_expression")?.description == "social_engineering,osx,url_expression")
        #expect(ThreatListDescriptor("social_engineering,osx") == nil)
    }

    @Test func `update the service is still writing is left aside`() throws {
        let databases = try BrowsingDatabases(directory: folder([
            self.appleDatabase: databaseFile(hashSizeBuckets: [(4, [[1, 2, 3, 4]])]),
            self.appleDatabase + ".tmp": Data("GSBD".utf8),
        ]))

        #expect(databases.databases.map(\.name) == ["apple,social_engineering,any_platform,url_expression"])
    }

    @Test func `folder without a database`() throws {
        let folder = try folder([:])

        #expect(throws: DatabaseError.databasesAreEmpty(folder.path)) {
            try BrowsingDatabases(directory: folder)
        }
    }
}
