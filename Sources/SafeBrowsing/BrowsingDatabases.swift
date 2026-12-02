import Foundation
import os

private let logger = Logger(subsystem: "asbs", category: "database")

/**
 A hash prefix of a URL found in a database: what the service has to check with the provider of the database.

 The framework makes one `Backend::Google::FullHashRequest` for each of them, and sends them in a `CheckFullHashes` message.
 */
public struct FullHashRequest: Sendable, Equatable {
    /**
     Provider of the database, `google` or `apple`.
     */
    public let provider: String

    /**
     What the database lists.
     */
    public let threatListDescriptor: ThreatListDescriptor

    /**
     The hash prefix that the database has.
     */
    public let hashPrefix: Data

    /**
     The expression of the URL whose hash has this prefix, e.g. `example.com/`:
     the host name or one of its suffixes, with the path or one of its prefixes.
     */
    public let expression: String

    /**
     Name of the database, e.g. `apple,social_engineering,any_platform,url_expression`.
     */
    public var databaseName: String {
        "\(self.provider),\(self.threatListDescriptor)"
    }

    /**
     Whether the database is the global cache, and not a list of threats.
     */
    public var isGlobalCache: Bool {
        self.threatListDescriptor.isGlobalCache
    }
}

/**
 The databases of the Safe Browsing service of the system, read from its files without asking the service.

 A lookup has two halves. The framework does the first one on its own, in the process that asks.
 The service does the second one, and only for a URL that has a match:

 ```
          first half: the framework              second half: the service

 URL ───▶ search the databases ───▶ match ───▶ check the full hash ───▶ flagged
          for its hash prefixes       │         with the provider        or not flagged
                                      │
                                      └──▶ no match: not flagged, nothing is sent
 ```

 `performURLLookup` is the first half, as `SafeBrowsing::BrowsingDatabaseCoordinator::performURLLookup` does it.
 A match means that the URL may be flagged, not that it is.

 ```swift
 let databases = try BrowsingDatabases()

 for database in databases.databases {
     print(database.name, database.hashCount)        // google,malware,osx,url_expression 186057
 }
 databases.performURLLookup(url).map(\.databaseName) // ["apple,social_engineering,any_platform,url_expression"]
 ```

 The files are private to macOS: a file that is not exactly as expected is refused.
 */
public struct BrowsingDatabases: Sendable {
    /**
     Folder of the databases of the service, with one folder for each provider.

     It is `com.apple.Safari.SafeBrowsing` in the cache folder of the user, the one `getconf DARWIN_USER_CACHE_DIR` prints.
     */
    public static let directory: URL = {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        // The length counts the end of the string.
        let length = confstr(_CS_DARWIN_USER_CACHE_DIR, &buffer, buffer.count)
        let cache = (2 ... buffer.count).contains(length)
            ? String(decoding: buffer.prefix(length - 1).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            : NSTemporaryDirectory()

        return URL(fileURLWithPath: cache, isDirectory: true).appendingPathComponent("com.apple.Safari.SafeBrowsing", isDirectory: true)
    }()

    /**
     The databases, sorted by name.
     */
    public let databases: [Database]

    /**
     Read the databases of a folder: one folder for each provider, one file for each database.

     - Throws: `DatabaseError.databasesAreEmpty` when there is no database,
       `DatabaseError.failedToInitializeDatabase` when a file is not in the format known here.
     */
    public init(directory: URL = BrowsingDatabases.directory) throws {
        let databases: [Database]

        do {
            databases = try Self.databases(in: directory)
        } catch {
            logger.error("Cannot read databases: \(error.localizedDescription, privacy: .public)")
            throw error
        }

        logger.debug("Read \(databases.count) databases in \(directory.path, privacy: .public)")

        let now = Date()

        for database in databases {
            let age = Int(now.timeIntervalSince(database.lastUpdateTime) / 60)

            logger.debug("Database \(database.name, privacy: .public): \(database.hashCount) hashes, last update \(age) min ago, \(database.lastUpdateTime.ISO8601Format(), privacy: .public)")
            // An old database gives old matches: this line is kept in the log.
            if database.isLate(at: now) {
                logger.notice("Database \(database.name, privacy: .public) is late: last update \(age) min ago, \(database.lastUpdateTime.ISO8601Format(), privacy: .public)")
            }
        }
        self.databases = databases
    }

    /**
     The databases of a folder, sorted by name. An update that the service is still writing is skipped.
     */
    private static func databases(in directory: URL) throws -> [Database] {
        let manager = FileManager.default
        var databases = [Database]()

        for provider in (try? manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)) ?? [] {
            // The service writes an update beside the database, in a `.tmp` file that it then renames to the database.
            for file in (try? manager.contentsOfDirectory(at: provider, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)) ?? []
                where file.pathExtension != "tmp"
            {
                try databases.append(Database(contentsOf: file, provider: provider.lastPathComponent))
            }
        }
        guard !databases.isEmpty else {
            throw DatabaseError.databasesAreEmpty(directory.path)
        }

        return databases.sorted { $0.name < $1.name }
    }

    /**
     Search the databases for the hashes of a URL.

     - Returns: One request for each database that has a hash prefix of the URL. Empty when there is no match.
     */
    public func performURLLookup(_ url: URL) -> [FullHashRequest] {
        guard let canonicalURL = CanonicalURL(url) else {
            return []
        }
        let expressions = canonicalURL.expressions
        let hashes = canonicalURL.computeHashes()
        var requests = [FullHashRequest]()

        for database in self.databases {
            for (expression, hash) in zip(expressions, hashes) {
                if let hashPrefix = database.lookupHash(hash) {
                    requests.append(FullHashRequest(provider: database.provider, threatListDescriptor: database.threatListDescriptor, hashPrefix: hashPrefix, expression: expression))
                }
            }
        }

        return requests
    }
}
