import CryptoKit
import Foundation

/**
 Errors raised when the databases of the Safe Browsing service can't be read, or updated.
 */
public enum DatabaseError: Error, LocalizedError, Equatable {
    /**
     The file at this path could not be opened.
     */
    case failedToOpenDatabase(String)
    /**
     The file at this path is not a database in the format known here.
     */
    case failedToInitializeDatabase(String)
    /**
     The folder at this path has no database.
     */
    case databasesAreEmpty(String)
    /**
     The Safe Browsing service can't be asked to update its databases.
     */
    case updateIsUnavailable
    /**
     The service did not say that it updated a database in this time.
     */
    case updateTimedOut(Duration)

    public var errorDescription: String? {
        switch self {
        case let .failedToOpenDatabase(path):
            "Failed to open database '\(path)'"
        case let .failedToInitializeDatabase(path):
            "Failed to initialize database '\(path)'"
        case let .databasesAreEmpty(path):
            "Databases are empty at: \(path)"
        case .updateIsUnavailable:
            "Database update is not available"
        case let .updateTimedOut(duration):
            "Databases not updated after \(duration)"
        }
    }
}

// MARK: - ThreatListDescriptor

/**
 What a database lists, in three parts. The names are the ones of `Backend::Google::ThreatListDescriptor`.
 */
public struct ThreatListDescriptor: Sendable, Equatable, CustomStringConvertible {
    /**
     Kind of threat, e.g. `social_engineering`, `malware`, `unwanted_software` or `high_confidence_allowlist`.
     */
    public let threatType: String

    /**
     Platform the list is for, e.g. `osx` or `any_platform`.
     */
    public let platformType: String

    /**
     Kind of entry, e.g. `url_expression`.
     */
    public let threatEntryType: String

    /**
     A threat list descriptor made of its three parts.
     */
    public init(threatType: String, platformType: String, threatEntryType: String) {
        self.threatType = threatType
        self.platformType = platformType
        self.threatEntryType = threatEntryType
    }

    /**
     The three parts with commas, e.g. `social_engineering,osx,url_expression`.
     This is the name of the file of the database.
     */
    public var description: String {
        "\(self.threatType),\(self.platformType),\(self.threatEntryType)"
    }

    /**
     Whether the list is the global cache: a list of URLs likely to be safe, not a list of threats.

     A URL in it has the `isGlobalCache` flag of its provider in a lookup result.
     */
    public var isGlobalCache: Bool {
        self.threatType == "high_confidence_allowlist"
    }

    /**
     A threat list descriptor read from its description, e.g. the name of a database file.
     Nil when the description does not have three parts.
     */
    init?(_ description: String) {
        let parts = description.split(separator: ",", omittingEmptySubsequences: false).map(String.init)

        guard
            parts.count == 3,
            !parts.contains("")
        else {
            return nil
        }
        self.init(threatType: parts[0], platformType: parts[1], threatEntryType: parts[2])
    }
}

// MARK: - Database

/**
 One database of the Safe Browsing service: the hash prefixes of one threat list of one provider.

 It is read from its file, the way `Backend::Google::Database` reads it.
 The properties have the names that `_SSBDatabaseStatus` gives for each database of the service.
 */
public struct Database: Sendable {
    /**
     Provider of the database, the name of its folder in lowercase: `google` or `apple`.
     */
    public let provider: String

    /**
     What the database lists.
     */
    public let threatListDescriptor: ThreatListDescriptor

    /**
     When the service last updated the database.
     */
    public let lastUpdateTime: Date

    /**
     When the service asks its provider for the next update.
     */
    public let nextPollingTime: Date

    /**
     The hash prefixes, in one bucket for each size.
     */
    let hashSizeBuckets: [HashSizeBucket]

    /**
     The provider and what the database lists, e.g. `google,malware,osx,url_expression`.
     */
    public var name: String {
        "\(self.provider),\(self.threatListDescriptor)"
    }

    /**
     Number of hash prefixes in the database.
     */
    public var hashCount: Int {
        self.hashSizeBuckets.reduce(0) { $0 + $1.count }
    }

    /**
     Whether the database is the global cache, and not a list of threats.
     */
    public var isGlobalCache: Bool {
        self.threatListDescriptor.isGlobalCache
    }

    /**
     Whether the service missed an update of the database: a whole time between two updates has passed
     since the next polling time. This happens when the Mac sleeps, is offline, or runs on its battery.
     */
    func isLate(at date: Date) -> Bool {
        date.timeIntervalSince(self.nextPollingTime) > self.nextPollingTime.timeIntervalSince(self.lastUpdateTime)
    }

    /**
     Search for a hash in the database.

     - Returns: The hash prefix of the database that the hash starts with, nil when there is none.
     */
    func lookupHash(_ hash: [UInt8]) -> Data? {
        for bucket in self.hashSizeBuckets where bucket.contains(hash) {
            return Data(hash.prefix(bucket.hashSize))
        }

        return nil
    }
}

/**
 Hash prefixes of the same size, sorted.
 */
struct HashSizeBucket: Sendable {
    /**
     Size of a hash prefix, in bytes.
     */
    let hashSize: Int

    /**
     Number of hash prefixes.
     */
    let count: Int

    /**
     The hash prefixes, one after the other.
     */
    let hashes: Data

    /**
     Whether a hash starts with one of the hash prefixes. The search is a binary search: the hash prefixes must be sorted.
     */
    func contains(_ hash: [UInt8]) -> Bool {
        guard self.hashSize <= hash.count else {
            return false
        }

        return self.hashes.withUnsafeBytes { buffer in
            var low = 0
            var high = self.count

            while low < high {
                let middle = (low + high) / 2
                let order = memcmp(buffer.baseAddress! + middle * self.hashSize, hash, self.hashSize)

                if order == 0 {
                    return true
                } else if order < 0 {
                    low = middle + 1
                } else {
                    high = middle
                }
            }

            return false
        }
    }

    /**
     Whether the hash prefixes are sorted, each one greater than the one before.
     */
    var isSorted: Bool {
        self.hashes.withUnsafeBytes { buffer in
            guard
                self.count > 1,
                let base = buffer.baseAddress
            else {
                return true
            }

            return (1 ..< self.count).allSatisfy { memcmp(base + ($0 - 1) * self.hashSize, base + $0 * self.hashSize, self.hashSize) < 0 }
        }
    }
}

// MARK: - File format

// The first four bytes of a database file, its version, and the sizes a hash prefix can have.
private let magic = Data("GSBD".utf8)
private let supportedVersion = 2
private let hashSizes = 4 ... SHA256.byteCount

extension Database {
    /**
     Read a database from its file. The file is named after its threat list descriptor, in the folder of its provider.

     The format is the one `Backend::Google::Database::read` takes. Every number is big-endian:

     ```
     offset   size   content
     ──────   ────   ───────────────────────────────────────
          0      4   "GSBD"
          4      4   version: 2
          8      8   last update time, in seconds since 1970
         16      8   next polling time, in seconds since 1970
         24      4   offset of the client state
         28      4   offset of the hash size buckets

     client state        4 bytes: its size, then its bytes

     hash size bucket    4 bytes: size of a hash prefix, 4 to 32
                         4 bytes: number of hash prefixes
                         the hash prefixes, sorted
     ```

     The hash size buckets follow each other to the end of the file.
     A file that is not exactly like this is refused.

     - Throws: `DatabaseError.failedToOpenDatabase` when the file can't be read,
       `DatabaseError.failedToInitializeDatabase` when it is not as expected.
     */
    init(contentsOf file: URL, provider: String) throws {
        guard let data = try? Data(contentsOf: file, options: .mappedIfSafe) else {
            throw DatabaseError.failedToOpenDatabase(file.path)
        }
        let failure = DatabaseError.failedToInitializeDatabase(file.path)

        guard
            let threatListDescriptor = ThreatListDescriptor(file.lastPathComponent),
            data.prefix(magic.count) == magic,
            data.readUInt(at: 4, size: 4) == supportedVersion,
            let lastUpdateTime = data.readUInt(at: 8, size: 8),
            let nextPollingTime = data.readUInt(at: 16, size: 8),
            let clientStateOffset = data.readUInt(at: 24, size: 4),
            let sizeBucketsOffset = data.readUInt(at: 28, size: 4),
            // The client state is read to check that it is all there.
            let clientStateSize = data.readUInt(at: clientStateOffset, size: 4),
            clientStateSize <= data.count - clientStateOffset - 4,
            sizeBucketsOffset <= data.count
        else {
            throw failure
        }

        var hashSizeBuckets = [HashSizeBucket]()
        var offset = sizeBucketsOffset

        while offset < data.count {
            guard
                let hashSize = data.readUInt(at: offset, size: 4),
                let count = data.readUInt(at: offset + 4, size: 4),
                hashSizes.contains(hashSize),
                count <= (data.count - offset - 8) / hashSize
            else {
                throw failure
            }
            let bucket = HashSizeBucket(hashSize: hashSize, count: count, hashes: data[offset + 8 ..< offset + 8 + hashSize * count])

            // The framework takes the hashes as they are: sorted is what the search here needs.
            guard bucket.isSorted else {
                throw failure
            }
            hashSizeBuckets.append(bucket)
            offset += 8 + hashSize * count
        }

        self.provider = provider.lowercased()
        self.threatListDescriptor = threatListDescriptor
        self.lastUpdateTime = Date(timeIntervalSince1970: TimeInterval(lastUpdateTime))
        self.nextPollingTime = Date(timeIntervalSince1970: TimeInterval(nextPollingTime))
        self.hashSizeBuckets = hashSizeBuckets
    }
}

private extension Data {
    /**
     Big-endian unsigned integer at an offset, nil when it is not all in the data.
     */
    func readUInt(at offset: Int, size: Int) -> Int? {
        guard
            offset >= 0,
            size <= 8,
            offset <= self.count - size
        else {
            return nil
        }
        let value = self[self.startIndex + offset ..< self.startIndex + offset + size].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }

        return Int(exactly: value)
    }
}
