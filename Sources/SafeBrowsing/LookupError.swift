import Foundation

/**
 Errors raised by Safe Browsing lookups.

 An error of the Safe Browsing service itself is thrown as is.
 */
public enum LookupError: Error, LocalizedError, Equatable {
    /**
     The SafariSafeBrowsing framework could not be loaded, or one of its classes does not have what is used of it.
     */
    case unavailable
    /**
     The string is neither a domain name nor a URL.
     */
    case invalidURL(String)
    /**
     The lookup completed with neither a result nor an error.
     */
    case noResult

    public var errorDescription: String? {
        switch self {
        case .unavailable:
            "Safe Browsing lookup is not available."
        case let .invalidURL(name):
            "Invalid domain name or URL: \(name)"
        case .noResult:
            "Safe Browsing lookup returned no result."
        }
    }
}
