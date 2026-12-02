import CryptoKit
import Foundation

/**
 A URL in the canonical form of the Safe Browsing databases.

 A database does not hold URLs. It holds hash prefixes of expressions: short forms of a URL, without its scheme.
 To search for a URL, it is made canonical, then cut into expressions, then each expression is hashed:

 ```
 http://WWW.Example.COM./a//b/../c?q=1
     │
     │  canonical form
     ▼
 www.example.com/a/c?q=1
     │
     │  expressions
     ▼
 www.example.com/a/c?q=1   www.example.com/a/c   www.example.com/   www.example.com/a/
 example.com/a/c?q=1       example.com/a/c       example.com/       example.com/a/
     │
     │  SHA-256 of each expression
     ▼
 32 bytes for each expression. A database holds the first bytes of a hash: its hash prefix.
 ```

 The canonical form is the one of `Backend::Google::CanonicalURL` in the framework.
 The Safe Browsing API of Google documents it:

 - the scheme, the user, the port and the fragment are not used;
 - the percent escapes of the host name and of the path are removed, again and again until none is left;
 - the host name is put in lowercase, without its extra dots;
 - an IPv4 address is rewritten in four decimal numbers;
 - the path loses its dot segments (`.` and `..`) and its repeated slashes;
 - a byte that needs a percent escape gets one, and the query is kept as it is.
 */
struct CanonicalURL {
    /**
     Canonical host name.
     */
    let hostName: String

    /**
     Whether the host is an address, which has no suffix to search for.
     */
    let isIPAddress: Bool

    /**
     Canonical path, starting with a slash.
     */
    let path: String

    /**
     Folders of the path, from the root.
     */
    let folders: [String]

    /**
     Query, without its question mark, nil when the URL has none.
     */
    let query: String?

    /**
     Make a URL canonical. Nil when the URL has no host name.
     */
    init?(_ url: URL) {
        guard
            let components = URLComponents(url: url, resolvingAgainstBaseURL: true),
            let encodedHost = components.encodedHost,
            let (hostName, isIPAddress) = canonicalizeHostName(encodedHost)
        else {
            return nil
        }

        self.hostName = hostName
        self.isIPAddress = isIPAddress
        (self.path, self.folders) = canonicalizePath(components.percentEncodedPath)
        self.query = components.percentEncodedQuery
    }

    /**
     The expressions to search for in the databases: each host name with each path.

     - Host names: the host name, then up to four of its suffixes.
       A suffix is taken from the last five labels, and is never the last label alone.
       Where the framework does so, it is never a top-level domain of more labels either, like `co.uk` or `github.io`.
       An address has no suffix.
     - Paths: the path with its query, the path, the root, then up to three folders from the root.

     ```
     http://a.b.c/1/2.html?param=1

              path with its query      path             root     folder
     a.b.c    a.b.c/1/2.html?param=1   a.b.c/1/2.html   a.b.c/   a.b.c/1/
     b.c      b.c/1/2.html?param=1     b.c/1/2.html     b.c/     b.c/1/
     ```
     */
    var expressions: [String] {
        let labels = self.hostName.split(separator: ".")
        var hostNames = [self.hostName]

        // Suffixes of a host name only: of its last five labels, never the last one alone, and never a top-level domain.
        if !self.isIPAddress {
            for start in max(1, labels.count - 5) ..< max(1, labels.count - 1) {
                let suffix = labels[start...].joined(separator: ".")

                if !frameworkSkipsTopLevelDomains || !isDomainTopLevel(suffix) {
                    hostNames.append(suffix)
                }
            }
        }

        var paths = [String]()

        if let query = self.query {
            paths.append("\(self.path)?\(query)")
        }
        paths.append(self.path)
        for count in 0 ... min(self.folders.count, 3) {
            paths.append("/" + self.folders[..<count].map { "\($0)/" }.joined())
        }

        var seen = Set<String>()

        return hostNames.flatMap { hostName in paths.map { hostName + $0 } }.filter { seen.insert($0).inserted }
    }

    /**
     SHA-256 of each expression, in the order of `expressions`.
     */
    func computeHashes() -> [[UInt8]] {
        self.expressions.map { Array(SHA256.hash(data: Data($0.utf8))) }
    }
}

// MARK: - Top-level domains

/**
 Whether the framework of this macOS leaves out a suffix that is a top-level domain.

 `Backend::Google::computeHostNameParts` does on macOS 27, and did not on macOS 14. The framework is the one that tells:
 its `-[NSURL ssb_hashes]` gives one hash for `a.co.uk`, and one more where `co.uk` is searched for too.
 True when the framework can't be asked.
 */
let frameworkSkipsTopLevelDomains: Bool = {
    let selector = NSSelectorFromString("ssb_hashes")

    guard
        Library.isSafariSafeBrowsingLoaded,
        let url = NSURL(string: "http://a.co.uk/"),
        url.responds(to: selector),
        let hashes = url.perform(selector)?.takeUnretainedValue() as? [Data]
    else {
        return true
    }

    return hashes.count == 1
}()

/**
 Whether a host name is a top-level domain: `com`, and also `co.uk` or `github.io`.

 This is the check of `Backend::Google::computeHostNameParts` in the framework, made with the same function:
 `_CFHostIsDomainTopLevel` of CFNetwork. No host name is a top-level domain when CFNetwork does not have it.
 */
let isDomainTopLevel: @Sendable (String) -> Bool = {
    // Boolean _CFHostIsDomainTopLevel(CFStringRef domain)
    typealias IsDomainTopLevel = @convention(c) (CFString) -> UInt8

    guard
        Library.isCFNetworkLoaded,
        let symbol = Library.symbol("_CFHostIsDomainTopLevel")
    else {
        return { _ in false }
    }
    let function = unsafeBitCast(symbol, to: IsDomainTopLevel.self)

    return { function($0 as CFString) != 0 }
}()

// MARK: - Canonicalization

/**
 Make canonical a host name taken from a URL, and tell whether it is an address.

 The percent escapes are removed, the letters are put in lowercase, and the extra dots are removed:
 at the start, at the end, and repeated. An IPv6 address is kept as it is.

 ```swift
 canonicalizeHostName("WWW.Example.COM.")    // ("www.example.com", false)
 canonicalizeHostName("0x7f.1")              // ("127.0.0.1", true)
 ```

 - Returns: Nil when nothing is left of the host name.
 */
func canonicalizeHostName(_ encodedHost: String) -> (hostName: String, isIPAddress: Bool)? {
    let labels = unescaped(Array(encodedHost.utf8))
        .map { (0x41 ... 0x5a).contains($0) ? $0 + 0x20 : $0 }
        .split(separator: UInt8(ascii: "."), omittingEmptySubsequences: true)
        .map(Array.init)

    guard !labels.isEmpty else {
        return nil
    }
    if let address = canonicalizeIPAddress(String(decoding: Array(labels.joined(separator: [UInt8(ascii: ".")])), as: UTF8.self)) {
        return (address, true)
    }

    return (labels.map { escaped($0) }.joined(separator: "."), encodedHost.contains(":"))
}

/**
 Rewrite an IPv4 address in four decimal numbers.

 The address can be written in decimal, octal or hexadecimal numbers, in one to four parts.

 ```swift
 canonicalizeIPAddress("0x7f.1")        // 127.0.0.1
 canonicalizeIPAddress("3279880203")    // 195.127.0.11
 ```

 - Returns: Nil when the host name is not an IPv4 address.
 */
func canonicalizeIPAddress(_ hostName: String) -> String? {
    var address = in_addr()
    var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))

    guard
        inet_aton(hostName, &address) != 0,
        inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count)) != nil
    else {
        return nil
    }

    return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
}

/**
 Make canonical a path taken from a URL, and list its folders from the root.

 The percent escapes are removed, then the dot segments (`.` and `..`) and the repeated slashes.

 ```swift
 canonicalizePath("/a//b/./c/../d")    // ("/a/b/d", ["a", "b"])
 canonicalizePath("/a/b/../")          // ("/a/", ["a"])
 ```
 */
func canonicalizePath(_ encodedPath: String) -> (path: String, folders: [String]) {
    let bytes = unescaped(Array(encodedPath.utf8))
    let current = Array(".".utf8)
    let parent = Array("..".utf8)
    var segments = [[UInt8]]()

    for segment in bytes.split(separator: UInt8(ascii: "/"), omittingEmptySubsequences: true).map(Array.init) {
        if segment == parent {
            _ = segments.popLast()
        } else if segment != current {
            segments.append(segment)
        }
    }

    let last = bytes.split(separator: UInt8(ascii: "/"), omittingEmptySubsequences: false).last.map(Array.init) ?? []
    let endsWithFolder = segments.isEmpty || last.isEmpty || last == current || last == parent
    let names = segments.map { escaped($0) }

    return (
        "/" + names.joined(separator: "/") + (endsWithFolder && !names.isEmpty ? "/" : ""),
        endsWithFolder ? names : names.dropLast(),
    )
}

/**
 Remove the percent escapes of the bytes, again and again until none is left: `%2541` gives `%41`, then `A`.
 */
private func unescaped(_ bytes: [UInt8]) -> [UInt8] {
    var bytes = bytes

    while true {
        var result = [UInt8]()
        var index = 0

        result.reserveCapacity(bytes.count)
        while index < bytes.count {
            if bytes[index] == UInt8(ascii: "%"), index + 2 < bytes.count,
               let high = hexValue(bytes[index + 1]), let low = hexValue(bytes[index + 2])
            {
                result.append(high << 4 | low)
                index += 3
            } else {
                result.append(bytes[index])
                index += 1
            }
        }
        if result.count == bytes.count {
            return result
        }
        bytes = result
    }
}

/**
 Value of a hexadecimal digit. Nil when the byte is not one.
 */
private func hexValue(_ byte: UInt8) -> UInt8? {
    switch byte {
    case UInt8(ascii: "0") ... UInt8(ascii: "9"): byte - UInt8(ascii: "0")
    case UInt8(ascii: "a") ... UInt8(ascii: "f"): byte - UInt8(ascii: "a") + 10
    case UInt8(ascii: "A") ... UInt8(ascii: "F"): byte - UInt8(ascii: "A") + 10
    default: nil
    }
}

/**
 The bytes as text. A percent escape is written for a space, a control byte, a byte that is not ASCII, `#` and `%`.
 */
private func escaped(_ bytes: [UInt8]) -> String {
    let hex = Array("0123456789ABCDEF".utf8)
    var result = [UInt8]()

    for byte in bytes {
        if byte <= 0x20 || byte >= 0x7f || byte == UInt8(ascii: "#") || byte == UInt8(ascii: "%") {
            result += [UInt8(ascii: "%"), hex[Int(byte >> 4)], hex[Int(byte & 0xf)]]
        } else {
            result.append(byte)
        }
    }

    return String(decoding: result, as: UTF8.self)
}
