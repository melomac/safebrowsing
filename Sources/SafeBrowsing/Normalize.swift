import CCurl
import Foundation

/**
 Normalize a domain name or a URL with the URL parser of curl, the way `xprotectd` does.

 The scheme is guessed when there is none, dot segments are removed,
 a numeric IPv4 address is rewritten, and an IPv6 address gets its brackets:

 ```swift
 normalize("example.com/a/../b")    // "http://example.com/b"
 normalize("2001:db8::1")           // "http://[2001:db8::1]/"
 normalize("not a URL")             // nil
 ```
 */
func normalize(_ string: String) -> String? {
    guard let handle = curl_url() else {
        return nil
    }
    defer { curl_url_cleanup(handle) }

    let flags = UInt32(CURLU_GUESS_SCHEME | CURLU_NON_SUPPORT_SCHEME)

    if curl_url_set(handle, CURLUPART_URL, string, flags) != CURLUE_OK {
        // An IPv6 address reads as a URL once in brackets.
        guard
            string.contains(":"),
            curl_url_set(handle, CURLUPART_URL, "[\(string)]", flags) == CURLUE_OK
        else {
            return nil
        }
    }

    var normalized: UnsafeMutablePointer<CChar>?

    guard
        curl_url_get(handle, CURLUPART_URL, &normalized, 0) == CURLUE_OK,
        let normalized
    else {
        return nil
    }
    defer { curl_free(normalized) }

    return String(cString: normalized)
}

/**
 The URL of a domain name or a URL, normalized.

 - Throws: `LookupError.invalidURL` when the string is neither a domain name nor a URL.
 */
func normalizedURL(_ string: String) throws -> URL {
    guard
        let normalized = normalize(string),
        let url = URL(string: normalized)
    else {
        throw LookupError.invalidURL(string)
    }

    return url
}
