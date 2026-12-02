import Foundation
@testable import SafeBrowsing
import Testing

struct CanonicalURLTests {
    func expressions(_ string: String) throws -> [String] {
        let url = try #require(URL(string: string))

        return try #require(CanonicalURL(url)).expressions
    }

    @Test func `host suffixes and path prefixes`() throws {
        #expect(try self.expressions("http://a.b.c/1/2.html?param=1") == [
            "a.b.c/1/2.html?param=1", "a.b.c/1/2.html", "a.b.c/", "a.b.c/1/",
            "b.c/1/2.html?param=1", "b.c/1/2.html", "b.c/", "b.c/1/",
        ])
    }

    @Test func `suffixes of the last five labels, never the last one alone`() throws {
        #expect(try self.expressions("http://a.b.c.d.e.f.g/1.html") == [
            "a.b.c.d.e.f.g/1.html", "a.b.c.d.e.f.g/",
            "c.d.e.f.g/1.html", "c.d.e.f.g/",
            "d.e.f.g/1.html", "d.e.f.g/",
            "e.f.g/1.html", "e.f.g/",
            "f.g/1.html", "f.g/",
        ])
    }

    @Test(.enabled(if: frameworkSkipsTopLevelDomains))
    func `suffix that is a top-level domain is left out, where the framework does so`() throws {
        #expect(try self.expressions("http://www.example.co.uk/1.html") == [
            "www.example.co.uk/1.html", "www.example.co.uk/",
            "example.co.uk/1.html", "example.co.uk/",
        ])
        #expect(try self.expressions("http://testsafebrowsing.appspot.com/") == ["testsafebrowsing.appspot.com/"])
        #expect(isDomainTopLevel("com.au"))
        #expect(!isDomainTopLevel("example.com.au"))
    }

    @Test func `address has no suffix`() throws {
        #expect(try self.expressions("http://1.2.3.4/1/") == ["1.2.3.4/1/", "1.2.3.4/"])
        #expect(try self.expressions("http://[2001:db8::1]/") == ["[2001:db8::1]/"])
    }

    @Test func `IPv4 address is rewritten in four decimal numbers`() throws {
        #expect(try self.expressions("http://3279880203/blah") == ["195.127.0.11/blah", "195.127.0.11/"])
        #expect(try self.expressions("http://0x7f.1/") == ["127.0.0.1/"])
        #expect(try self.expressions("http://017.0.0.1/") == ["15.0.0.1/"])
        #expect(canonicalizeIPAddress("example.com") == nil)
    }

    @Test func `root and three folders at most`() throws {
        #expect(try self.expressions("http://example.com/1/2/3/4/5.html") == [
            "example.com/1/2/3/4/5.html", "example.com/", "example.com/1/", "example.com/1/2/", "example.com/1/2/3/",
        ])
    }

    @Test func `domain name is its root`() throws {
        #expect(try self.expressions("http://example.com") == ["example.com/"])
        #expect(try self.expressions("https://user:secret@example.com:8443/#fragment") == ["example.com/"])
    }

    @Test func `host name and path are made canonical`() throws {
        #expect(try self.expressions("http://WWW.Example.COM./a//b/./c/../d").first == "www.example.com/a/b/d")
        #expect(try self.expressions("http://example.com/%25%32%35").first == "example.com/%25")
        #expect(try self.expressions("http://example.com/a%20b/%7Ec").first == "example.com/a%20b/~c")
        #expect(try self.expressions("http://example.com/a/b/../").first == "example.com/a/")
    }

    @Test func `hashes are the SHA-256 of the expressions`() throws {
        let url = try #require(URL(string: "http://www.example.com/a"))
        let canonicalURL = try #require(CanonicalURL(url))

        #expect(canonicalURL.expressions == ["www.example.com/a", "www.example.com/", "example.com/a", "example.com/"])
        #expect(canonicalURL.computeHashes() == canonicalURL.expressions.map { hash($0) })
    }

    /**
     The hashes the framework computes for a URL, with its `-[NSURL ssb_hashes]`. Nil when it does not have this method.
     */
    static func frameworkHashes(_ string: String) -> [[UInt8]]? {
        let selector = NSSelectorFromString("ssb_hashes")

        guard
            Library.isSafariSafeBrowsingLoaded,
            let url = NSURL(string: string),
            url.responds(to: selector),
            let hashes = url.perform(selector)?.takeUnretainedValue() as? [Data]
        else {
            return nil
        }

        return hashes.map { Array($0) }
    }

    @Test(.enabled(if: CanonicalURLTests.frameworkHashes("http://example.com/") != nil), arguments: [
        "http://www.example.com/",
        "https://testsafebrowsing.appspot.com/s/malware.html?a=1&b=2",
        "https://a.b.example.co.uk/1/2/3.html?q=1",
        "http://a.b.c.d.e.f.g/1/2/3/4/5.html?x",
        "http://www.shop.example.com.au/a/b/",
        "http://user.github.io/x",
        "http://192.168.0.1/a/b?c",
        "http://WWW.Example.COM./a//b/../c?q=1",
        "http://example.com/a%20b/%7Ec",
    ])
    func `hashes are the ones of the framework, in the same order`(string: String) throws {
        let url = try #require(URL(string: string))

        #expect(try #require(CanonicalURL(url)).computeHashes() == Self.frameworkHashes(string))
    }
}
