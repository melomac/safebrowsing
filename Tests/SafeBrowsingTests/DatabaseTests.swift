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

    @Test func `database is late when a whole time between two updates has passed since its next polling time`() throws {
        let database = try #require(BrowsingDatabases(directory: folder([self.appleDatabase: databaseFile(hashSizeBuckets: [])])).databases.first)
        let interval = database.nextPollingTime.timeIntervalSince(database.lastUpdateTime)

        #expect(interval == 1800)
        #expect(!database.isLate(at: database.lastUpdateTime))
        #expect(!database.isLate(at: database.nextPollingTime + interval))
        #expect(database.isLate(at: database.nextPollingTime + interval + 1))
    }

    // MARK: Database lookup

    /**
     Databases with `example.com` in a database of threats.
     */
    func databases() throws -> BrowsingDatabases {
        try BrowsingDatabases(directory: folder([
            self.appleDatabase: databaseFile(hashSizeBuckets: [(4, [Array(hash("example.com/").prefix(4))])]),
        ]))
    }

    @Test func `name is searched for in the databases as its URL`() throws {
        let databases = try self.databases()
        let listed = try databases.performURLLookup("example.com")
        let unlisted = try databases.performURLLookup("example.org/path")

        #expect(listed.url.absoluteString == "http://example.com/")
        #expect(listed.needsFullHashCheck)
        #expect(listed.fullHashRequests.map(\.databaseName) == ["apple,social_engineering,any_platform,url_expression"])
        #expect(listed.fullHashRequests.map(\.expression) == ["example.com/"])
        #expect(listed.expressions == ["example.com/"])
        #expect(unlisted.url.absoluteString == "http://example.org/path")
        #expect(unlisted.expressions == ["example.org/path", "example.org/"])
        #expect(!unlisted.needsFullHashCheck)
        #expect(unlisted.fullHashRequests.isEmpty)
    }

    @Test func `database lookup result is one line of text, or JSON`() throws {
        let databases = try self.databases()
        let listed = try databases.performURLLookup("example.com")
        let unlisted = try databases.performURLLookup("example.org")
        let hashPrefix = Data(hash("example.com/").prefix(4)).map { String(format: "%02x", $0) }.joined()

        #expect(listed.description == "example.com/ -> apple,social_engineering,any_platform,url_expression{hashPrefix=\(hashPrefix)}")
        #expect(unlisted.description == "example.org/ -> no match")
        // The expression that matched is the one printed, not the URL searched for.
        #expect(try databases.performURLLookup("https://user@www.example.com:8443/a/b.html?c#d").description == listed.description)
        #expect(try databases.performURLLookup("www.example.org/a/b.html?c").description == "www.example.org/a/b.html?c -> no match")
        #expect(listed.description(colored: true).hasPrefix("\u{1B}[31mexample.com/\u{1B}[0m -> "))
        #expect(unlisted.description(colored: true) == unlisted.description)
        #expect(listed.highlight("example.com", colored: true) == "\u{1B}[31mexample.com\u{1B}[0m")
        #expect(unlisted.highlight("example.org", colored: true) == "example.org")
        #expect(try listed.json() == #"{"fullHashRequests":[{"expression":"example.com/","hashPrefix":"\#(hashPrefix)","platformType":"any_platform","provider":"apple","threatEntryType":"url_expression","threatType":"social_engineering"}],"url":"http://example.com/"}"#)
        #expect(try unlisted.json() == #"{"fullHashRequests":[],"url":"http://example.org/"}"#)
    }

    @Test func `expressions that matched are the ones of the databases of threats, of some providers when asked`() throws {
        let databases = try BrowsingDatabases(directory: folder([
            self.appleDatabase: databaseFile(hashSizeBuckets: [(4, [Array(hash("example.com/").prefix(4))])]),
            "Google/malware,osx,url_expression": databaseFile(hashSizeBuckets: [(4, [Array(hash("www.example.com/a").prefix(4))])]),
            "Google/high_confidence_allowlist,osx,url_expression": databaseFile(hashSizeBuckets: [(32, [hash("www.example.com/")])]),
        ]))
        let listed = try databases.performURLLookup("www.example.com/a")

        // In the order they were found: the databases by name, and the allowlist aside.
        #expect(listed.matchedExpressions() == ["example.com/", "www.example.com/a"])
        #expect(listed.matchedExpressions(providers: ["google"]) == ["www.example.com/a"])
        #expect(listed.matchedExpressions(providers: ["apple"]) == ["example.com/"])
        // Each provider again when none of these has a match.
        #expect(listed.matchedExpressions(providers: ["tencent"]) == ["example.com/", "www.example.com/a"])
        #expect(try databases.performURLLookup("www.example.com").matchedExpressions() == ["example.com/"])
        #expect(try databases.performURLLookup("www.example.org").matchedExpressions().isEmpty)
    }

    @Test func `string that is neither a domain name nor a URL is not searched for`() throws {
        let databases = try self.databases()

        #expect(throws: LookupError.invalidURL("not a name")) {
            try databases.performURLLookup("not a name")
        }
    }

    @Test func `expressions that matched are told for a URL that is flagged, from the databases of the providers that flagged it`() throws {
        let databases = try BrowsingDatabases(directory: folder([
            self.appleDatabase: databaseFile(hashSizeBuckets: [(4, [Array(hash("example.com/").prefix(4))])]),
            "Google/malware,osx,url_expression": databaseFile(hashSizeBuckets: [(4, [Array(hash("www.example.com/a").prefix(4))])]),
        ]))
        let url = try #require(URL(string: "http://www.example.com/a"))
        let apple = ServiceLookupResult(provider: "SSBProviderApple", isPhishing: true, isKnownToBeUnsafe: true)
        let google = ServiceLookupResult(provider: "SSBProviderGoogle", isMalware: true, isKnownToBeUnsafe: true)
        let other = ServiceLookupResult(provider: "SSBProviderAppleIntelligence", isPhishing: true, isKnownToBeUnsafe: true)

        #expect(LookupResult(url: url, services: [ServiceLookupResult(provider: "SSBProviderGoogle"), apple]).matchedExpressions(in: databases) == ["example.com/"])
        #expect(LookupResult(url: url, services: [google, ServiceLookupResult(provider: "SSBProviderApple")]).matchedExpressions(in: databases) == ["www.example.com/a"])
        #expect(LookupResult(url: url, services: [google, apple]).matchedExpressions(in: databases) == ["example.com/", "www.example.com/a"])
        // A provider with no database of its own: each expression that matched.
        #expect(LookupResult(url: url, services: [other]).matchedExpressions(in: databases) == ["example.com/", "www.example.com/a"])
        // Not flagged: none.
        #expect(LookupResult(url: url, services: [ServiceLookupResult(provider: "SSBProviderGoogle")]).matchedExpressions(in: databases).isEmpty)
    }
}
