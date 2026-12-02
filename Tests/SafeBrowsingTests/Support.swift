import CryptoKit
import Foundation

/**
 SHA-256 of an expression.
 */
func hash(_ expression: String) -> [UInt8] {
    Array(SHA256.hash(data: Data(expression.utf8)))
}

/**
 A database file with this client state and these hash size buckets, updated at this time.
 */
func databaseFile(
    magic: String = "GSBD",
    version: UInt32 = 2,
    lastUpdateTime: UInt64 = 1_795_742_303,
    clientState: [UInt8] = [0x0a, 0x0b, 0x0c],
    sizeBucketsOffset: UInt32? = nil,
    hashSizeBuckets: [(hashSize: UInt32, hashes: [[UInt8]])],
    trailing: [UInt8] = [],
) -> Data {
    func bigEndian(_ value: some FixedWidthInteger) -> [UInt8] {
        withUnsafeBytes(of: value.bigEndian) { Array($0) }
    }
    var bytes = Array(magic.utf8) + bigEndian(version)

    // The last update time and the next polling time, half an hour later, then where the client state and the buckets are.
    bytes += bigEndian(lastUpdateTime) + bigEndian(lastUpdateTime + 1800)
    bytes += bigEndian(UInt32(32)) + bigEndian(sizeBucketsOffset ?? UInt32(36 + clientState.count))
    bytes += bigEndian(UInt32(clientState.count)) + clientState
    for bucket in hashSizeBuckets {
        bytes += bigEndian(bucket.hashSize) + bigEndian(UInt32(bucket.hashes.count)) + bucket.hashes.flatMap(\.self)
    }

    return Data(bytes + trailing)
}

/**
 A folder of databases: a path under the folder for each file.
 */
func folder(_ files: [String: Data]) throws -> URL {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("SafeBrowsingTests-\(UUID().uuidString)", isDirectory: true)

    for (path, data) in files {
        let file = folder.appendingPathComponent(path)

        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: file)
    }

    return folder
}
