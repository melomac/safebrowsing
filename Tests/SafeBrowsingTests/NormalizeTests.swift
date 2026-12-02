import Foundation
@testable import SafeBrowsing
import Testing

struct NormalizeTests {
    @Test func `domain name gets a scheme and a path`() {
        #expect(normalize("example.com") == "http://example.com/")
        #expect(normalize("example.com:8080/a") == "http://example.com:8080/a")
        #expect(normalize("ftp.example.com") == "ftp://ftp.example.com/")
    }

    @Test func `URL keeps its parts`() {
        #expect(normalize("https://example.com/a?q=1#fragment") == "https://example.com/a?q=1#fragment")
        #expect(normalize("x://example.com/a") == "x://example.com/a")
    }

    @Test func `dot segments are removed`() {
        #expect(normalize("example.com/a/./b/../c") == "http://example.com/a/c")
    }

    @Test func `IPv4 address is rewritten`() {
        #expect(normalize("http://127.1/") == "http://127.0.0.1/")
        #expect(normalize("http://0x7f.0.0.1/") == "http://127.0.0.1/")
    }

    @Test func `IPv6 address gets its brackets`() {
        #expect(normalize("2001:db8::1") == "http://[2001:db8::1]/")
        #expect(normalize("[2001:db8::1]:8080/a") == "http://[2001:db8::1]:8080/a")
    }

    @Test func `neither a domain name nor a URL`() {
        #expect(normalize("") == nil)
        #expect(normalize("not a URL") == nil)
        #expect(normalize("/a/path") == nil)
    }
}
